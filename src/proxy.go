// proxy.go 透明 TLS 接管。
//
// 只处理被 iptables 重定向进来的连接：用 SO_ORIGINAL_DST 取回原始目标，
// 读到 ClientHello 后按策略序列发送（先直发、再逐级加碎），
// 其余字节原样双向转发。分片失败即回退，绝不比直连更差。
package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
	"golang.org/x/sys/unix"
)

const soOriginalDst = 80

// 全局竞速闸门：同时最多这么多个出口探测在飞。
// 页面几十条连接同时抢速时若不设闸，几百条 TLS 会把上行和 NAT 表打满，
// 真正的数据反而挤不动（实测 14 条并发时 8 个域首轮全败、整批卡 4.9s）。
const raceGate = 24

type proxy struct {
	cfg  *settings
	st   *state
	logf func(string, ...any)
	ln   net.Listener
	sem  chan struct{}
}

func newProxy(cfg *settings, st *state, logf func(string, ...any)) *proxy {
	return &proxy{cfg: cfg, st: st, logf: logf, sem: make(chan struct{}, raceGate)}
}

func (p *proxy) start() error {
	ln, err := net.Listen("tcp4", p.cfg.TLSListen)
	if err != nil {
		return err
	}
	p.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	return nil
}

func (p *proxy) stop() {
	if p.ln != nil {
		_ = p.ln.Close()
	}
}

func (p *proxy) handle(c net.Conn) {
	defer func() {
		if v := recover(); v != nil {
			p.logf("连接处理 panic: %v", v)
			_ = c.Close()
		}
	}()

	dst, ok := originalDst(c)
	if !ok || strings.HasPrefix(dst, "127.") || portPart(dst) == "" {
		_ = c.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 明文 HTTP 不改写，纯转发。
	if portPart(dst) == "80" {
		up, err := dial(ctx, dst, 6*time.Second)
		if err != nil {
			p.st.inc(&p.st.c.TLSFail)
			_ = c.Close()
			return
		}
		p.st.inc(&p.st.c.TLSConns)
		relay(c, up)
		return
	}

	record, err := tlsfrag.ReadInitialTLSRecord(c)
	if err != nil {
		_ = c.Close()
		return
	}
	// 非 TLS 握手记录：原样转发，不干预。
	if len(record) < 6 || record[0] != tlsfrag.TlsHandshakeRecord {
		p.passthrough(c, ctx, dst, record)
		return
	}
	_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(record)
	if err != nil || sniPos <= 0 || sniLen <= 0 {
		p.passthrough(c, ctx, dst, record)
		return
	}
	sni := normalizeName(string(record[sniPos : sniPos+sniLen]))
	p.st.setSNI(sni)

	if !isGoogle(sni) {
		// 段重叠误伤进来的非谷歌域：原样转发，绝不改写。
		p.passthrough(c, ctx, dst, record)
		return
	}

	conn, first, herr := p.race(ctx, dst, sni, record, sniPos, sniLen)
	if herr != nil {
		p.st.inc(&p.st.c.TLSFail)
		p.logf("握手失败 %s (%s): %v", dst, sni, herr)
		_ = c.Close()
		return
	}
	p.st.inc(&p.st.c.TLSConns)
	p.st.inc(&p.st.c.TLSFrag)
	if _, werr := c.Write(first); werr != nil {
		_ = conn.Close()
		_ = c.Close()
		return
	}
	res := relay(c, conn)
	if res.up > 0 && res.up < 512 && res.down == 0 && res.alive < 3*time.Second {
		// 握手通、数据全无：这类地址必须立刻出局，否则池下一轮又把它投给新连接。
		p.logf("出口假活 %s (%s) 上行=%dB 下行=0", dst, sni, res.up)
		p.st.pool.markBad(hostPart(dst))
	}
}

// passthrough 原样转发首包后接管双向转发。
func (p *proxy) passthrough(c net.Conn, ctx context.Context, dst string, record []byte) {
	up, err := dial(ctx, dst, 6*time.Second)
	if err != nil {
		p.st.inc(&p.st.c.TLSFail)
		_ = c.Close()
		return
	}
	p.st.inc(&p.st.c.TLSConns)
	if _, werr := up.Write(record); werr != nil {
		_ = up.Close()
		_ = c.Close()
		return
	}
	relay(c, up)
}

// candidates 本次可尝试的落地地址：原始目的地址优先，其后是真实握过手的出口池，
// 最后才是内置锚点。
//
// 顺序不能反：客户端拿到的 dst 来自我们自己的 DNS，通常就是当前可用地址；
// 用锚点替换 dst 会把可用地址换成黑洞（实测 www.google.com 的 dst 可达、
// 锚点是黑洞，表现为 000）。
func (p *proxy) candidates(dst string, limit int) []string {
	host := hostPart(dst)
	port := portPart(dst)

	var good, cold []string
	seen := map[string]bool{host: true}
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		hp := net.JoinHostPort(ip, port)
		if p.st.pool.isBad(ip) {
			cold = append(cold, hp)
		} else {
			good = append(good, hp)
		}
	}

	for _, ip := range p.st.pool.best() {
		add(ip)
	}
	for _, ip := range anchors() {
		add(ip)
	}

	// dst 始终排第一：它来自我们自己的 DNS，通常就是当前可用地址。
	out := append([]string{dst}, good...)
	out = append(out, cold...)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// race 多策略错位并发竞速。
//
// 本线路的失败有三种：SYN 被丢（dial 超时）、ClientHello 后被 RST（SNI 阻断）、
// 以及「只回 ServerHello 不给证书」的假活出口（用它必然 000）。
// 候选按序号错位分配到阶梯上的不同分片策略，一轮内同时候选多种绕法，
// 且每个 IP 只用一种策略（同 IP 并发 TLS 会被 RST）。两轮错位覆盖全部组合。
func (p *proxy) race(ctx context.Context, dst, sni string, record []byte, sniPos, sniLen int) (net.Conn, []byte, error) {
	cands := p.candidates(dst, 10)
	// 稳态（池里已有可用出口）时首轮只打前 3 条：每连接并发 10 条是冷启动
	// 才需要的火力，稳态下它只会挤占带宽、拖慢正文。
	first := cands
	if p.st.pool.size() >= 2 && len(cands) > 3 {
		first = cands[:3]
	}
	f := p.cfg.Frag
	ladder := []plan{
		offPlan,
		{8, f.Segments, 20, true, false, false, "8段20ms"},
		{4, f.Segments, 30, true, false, false, "4段30ms"},
		{2, f.Segments, 50, true, false, false, "2段50ms"},
	}
	var lastErr error
	for rnd := 0; rnd < 2; rnd++ {
		list := cands
		if rnd == 0 {
			list = first
		}
		c, head, err := p.round(ctx, dst, list, ladder, rnd, record, sniPos, sniLen)
		if err == nil {
			return c, head, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("全部候选与策略均失败")
	}
	return nil, nil, lastErr
}

type raceHit struct {
	c    net.Conn
	head []byte
	who  string
	pln  string
	rtt  time.Duration
	fail string
	weak bool // 只有 ServerHello、没有后续记录：可疑假活，仅作最后退路
}

// round 一轮：每个候选用各自错位分配的策略并发完成「连接 + 发送 + 等证书」。
func (p *proxy) round(ctx context.Context, dst string, cands []string, ladder []plan, rnd int, record []byte, sniPos, sniLen int) (net.Conn, []byte, error) {
	rctx, rcancel := context.WithCancel(ctx)
	ch := make(chan raceHit, len(cands))

	for i, t := range cands {
		pl := ladder[(i+rnd*2)%len(ladder)]
		go func(t string, pl plan) {
			// 闸门排队超过 500ms 就放弃这条候选：宁可少试一个，也不把连接拖长。
			select {
			case p.sem <- struct{}{}:
				defer func() { <-p.sem }()
			case <-time.After(500 * time.Millisecond):
				ch <- raceHit{who: t, pln: pl.name, fail: "busy"}
				return
			case <-rctx.Done():
				ch <- raceHit{who: t, pln: pl.name, fail: "cancel"}
				return
			}
			ch <- p.attempt(rctx, t, pl, record, sniPos, sniLen)
		}(t, pl)
	}

	var diag []string
	var weak *raceHit
	for i := 0; i < len(cands); i++ {
		select {
		case v := <-ch:
			if v.c == nil {
				if v.fail != "" {
					p.st.pool.markBad(hostPart(v.who))
					if len(diag) < 4 {
						diag = append(diag, v.who+" "+v.fail+" ("+v.pln+")")
					}
				}
				continue
			}
			if v.weak {
				if weak == nil {
					vv := v
					weak = &vv
				} else {
					_ = v.c.Close()
				}
				continue
			}
			rcancel()
			go func(left int) {
				for j := 0; j < left; j++ {
					if x := <-ch; x.c != nil {
						_ = x.c.Close()
					}
				}
			}(len(cands) - i - 1)
			if v.pln != "不分片" || hostPart(v.who) != hostPart(dst) {
				p.logf("握手成功 %s -> %s (%s)", dst, v.who, v.pln)
			}
			p.st.pool.mark(hostPart(v.who), v.rtt)
			return v.c, v.head, nil
		case <-ctx.Done():
			rcancel()
			return nil, nil, ctx.Err()
		}
	}
	rcancel()

	// 整轮没有拿到证书的候选，才退用「只有 ServerHello」的弱出口。
	// HelloRetryRequest 等合法情形也会只回一条握手记录，不能一刀切判死。
	if weak != nil {
		p.logf("退用弱出口 %s -> %s (%s)", dst, weak.who, weak.pln)
		return weak.c, weak.head, nil
	}

	msg := "第" + strconv.Itoa(rnd+1) + "轮全部候选失败"
	if len(diag) > 0 {
		msg += ": " + strings.Join(diag, " | ")
		p.logf("诊断 %s (第%d轮): %s", dst, rnd+1, strings.Join(diag, " | "))
	}
	return nil, nil, errors.New(msg)
}

// attempt 单个候选的一次尝试。
func (p *proxy) attempt(ctx context.Context, target string, pl plan, record []byte, sniPos, sniLen int) raceHit {
	cctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()
	start := time.Now()
	cn, err := dial(cctx, target, 700*time.Millisecond)
	if err != nil {
		return raceHit{who: target, pln: pl.name, fail: "dial " + err.Error()}
	}
	if err := sendPlan(cn, record, sniPos, sniLen, pl); err != nil {
		_ = cn.Close()
		return raceHit{who: target, pln: pl.name, fail: "send " + err.Error()}
	}
	// 首包窗口。线路 RTT 波动到 400ms 以上时，900ms 已经读不到 ServerHello。
	_ = cn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	buf := make([]byte, 4096)
	n, err := cn.Read(buf)
	if err != nil || n == 0 {
		_ = cn.Close()
		return raceHit{who: target, pln: pl.name, fail: "read " + errStr(err)}
	}
	head := append([]byte(nil), buf[:n]...)

	// 真出口在 ServerHello 之后必定紧跟 Certificate / EncryptedExtensions，
	// 同一 RTT 内就会到达。只给 ServerHello 然后静默的，是中间层伪造的假活出口。
	// 续读窗口必须覆盖一个完整 RTT：RTT 400ms 时 Certificate 要再等 400ms 才到，
	// 200ms 会把真出口全部误判成「只有 ServerHello 的假活」，池子里只剩伪造出口。
	_ = cn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	more := make([]byte, 16384)
	got := 0
	for got < len(more) {
		n2, e2 := cn.Read(more[got:])
		got += n2
		if e2 != nil {
			if te, ok := e2.(net.Error); ok && te.Timeout() {
				break
			}
			_ = cn.Close()
			p.st.pool.markBad(hostPart(target))
			return raceHit{who: target, pln: pl.name, fail: "dead-after-hello"}
		}
	}
	_ = cn.SetReadDeadline(time.Time{})
	return raceHit{c: cn, head: append(head, more[:got]...), who: target, pln: pl.name, rtt: time.Since(start), weak: got == 0}
}

// errStr 把读错误压成短标签，便于日志按类型统计。
func errStr(err error) string {
	if err == nil {
		return "eof"
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "timeout"
	}
	return err.Error()
}

// originalDst 通过 SO_ORIGINAL_DST 取回 REDIRECT 之前的原始目标。
func originalDst(c net.Conn) (string, bool) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", false
	}
	var (
		ip    net.IP
		port  int
		found bool
	)
	_ = raw.Control(func(fd uintptr) {
		var sa unix.RawSockaddrInet4
		size := uint32(unsafe.Sizeof(sa))
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT, fd, unix.SOL_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0,
		)
		if errno != 0 {
			return
		}
		ip = net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3])
		// sa.Port 是网络序字节被当主机序读出的值，需要换回。
		port = int(sa.Port>>8 | sa.Port<<8)
		found = true
	})
	if !found || ip == nil || port <= 0 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), true
}
