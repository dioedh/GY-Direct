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
	"sync"
	"time"
	"unsafe"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
	"golang.org/x/sys/unix"
)

const soOriginalDst = 80

// 全局竞速闸门：同时最多这么多个出口探测在飞。
const raceGate = 24

// 全局 SYN 节拍：本线路按「到谷歌段的 SYN 频次」做临时限速，同一秒打出
// 十几个 SYN 就会被丢到全灭（实测连续 10 连出现 4 连 000，停一会又恢复）。
// 浏览器开一个页面就是几十条并发连接，模块必须在出口这一侧自己排队，
// 用固定节拍把 SYN 摊开，而不是让并发直接打到线路上。
const synInterval = 150 * time.Millisecond

type proxy struct {
	cfg     *settings
	st      *state
	logf    func(string, ...any)
	ln      net.Listener
	sem     chan struct{}
	synMu   sync.Mutex
	synNext time.Time
}

// synGate 按全局节拍放行一次出站 SYN。
func (p *proxy) synGate() {
	p.synMu.Lock()
	now := time.Now()
	if p.synNext.After(now) {
		w := p.synNext.Sub(now)
		p.synNext = p.synNext.Add(synInterval)
		p.synMu.Unlock()
		time.Sleep(w)
		return
	}
	p.synNext = now.Add(synInterval)
	p.synMu.Unlock()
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
	// 出口身份必须在 relay 之前取：relay 结束连接已关，但地址仍可读；
	// 关键是这里要拿到「实际连上的那一端」，而不是客户端请求的目标地址。
	exitIP := ""
	if ra := conn.RemoteAddr(); ra != nil {
		exitIP = hostPart(ra.String())
	}
	// 不用 relayEarly：实测「上行有数据后 1.2 秒无下行即切断」会把正常但
	// 首字节偏慢的出口一起杀掉（10 连从 10/10 掉到 4/10）。假活出口靠
	// relay 结束后的 up>0/down=0 判据标记，宁可让个别假活多占一次连接。
	res := relay(c, conn)
	if res.up > 0 && res.up < 512 && res.down == 0 && res.alive < 3*time.Second {
		// 握手通、数据全无：拉黑的是出口，不是目标。
		// 早先误标 dst 导致假活出口永不出局，每条新连接都重新撞它一次。
		p.logf("出口假活 目标=%s 出口=%s (%s) 上行=%dB 下行=0", dst, exitIP, sni, res.up)
		if exitIP != "" && exitIP != hostPart(dst) {
			p.st.pool.markBad(exitIP)
			// 同时记域名维度：该出口只是对这个域名不通，别的域名可能完全正常。
			p.st.pool.markHostBad(sni, exitIP)
		}
		return
	}
	if exitIP != "" && res.down > 0 {
		// 真正传过数据才记为域名亲和，避免把「握手成功但假活」的出口写进去。
		p.st.pool.markAff(sni, exitIP)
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
func (p *proxy) candidates(dst, sni string) []string {
	host := hostPart(dst)
	port := portPart(dst)

	var good, cold []string
	seen := map[string]bool{host: true}
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		if p.st.pool.isHostBad(sni, ip) {
			return // 该出口对这个域名假活过，别再投。
		}
		hp := net.JoinHostPort(ip, port)
		if p.st.pool.isBad(ip) {
			cold = append(cold, hp)
		} else {
			good = append(good, hp)
		}
	}

	// 域名亲和最优先：这个域名上次真正传过数据的出口，直接排在 dst 之后。
	// 阻断按域名生效，换一个域名仍然用同一个全局池会互相拖累。
	var aff string
	if ip := p.st.pool.affinity(sni); ip != "" && ip != host {
		aff = net.JoinHostPort(ip, port)
		seen[ip] = true
	}
	// 顺序回到「池优先、锚点兜底」：锚点表虽有 30 条，但除少数几个老地址外
	// 都是抽样探测出来的瞬时可用地址，一小时后大概率失效。让它们抢在池之前，
	// 等于每次都用未验证地址去撞墙（实测 10 连从 6/8 掉到 2/10）。
	// 池里带 rtt 的地址才是本机真实用通过过的，锚点只在池打空时补位。
	for _, ip := range p.st.pool.best() {
		add(ip)
	}
	for _, ip := range anchors() {
		add(ip)
	}

	// dst 来自我们自己的 DNS，通常可用，所以默认排第一。
	// 但它一旦被判定为坏（dial 超时会被 markBad），就不能再占首位：
	// 实测 DNS 缓存的 IP 常在几分钟内变成死地址，若仍排第一，每条连接都要
	// 白等它 700ms 才轮到真正能用的出口，表现为「直连能通、走模块全是 000」。
	var out []string
	if !p.st.pool.isBad(host) {
		out = append(out, dst)
	}
	if aff != "" {
		out = append(out, aff)
	}
	out = append(out, good...)
	if p.st.pool.isBad(host) {
		out = append(out, dst) // 降权但仍保留最后的机会
	}
	out = append(out, cold...)
	return out
}

// race 多策略错位并发竞速。
//
// 本线路的失败有三种：SYN 被丢（dial 超时）、ClientHello 后被 RST（SNI 阻断）、
// 以及「只回 ServerHello 不给证书」的假活出口（用它必然 000）。
// 候选按序号错位分配到阶梯上的不同分片策略，一轮内同时候选多种绕法，
// 且每个 IP 只用一种策略（同 IP 并发 TLS 会被 RST）。两轮错位覆盖全部组合。
func (p *proxy) race(ctx context.Context, dst, sni string, record []byte, sniPos, sniLen int) (net.Conn, []byte, error) {
	cands := p.candidates(dst, sni)
	// 严格单发串行。本线路对「同一时刻多个到谷歌段的 SYN」做频次限速：
	// 实测 --resolve 单发能 302，而模块一次并发 3～10 条时同一批 IP 反而全部
	// dial i/o timeout。所以固定一次只打一个地址，用多轮轮换覆盖不同 /16，
	// 而不是拿并发去赌。
	seq := diversify(cands, 4)
	if len(seq) == 0 {
		seq = cands
	}
	if aff := p.st.pool.affinity(sni); aff != "" && !p.st.pool.isBad(aff) && !p.st.pool.isHostBad(sni, aff) {
		hp := net.JoinHostPort(aff, portPart(dst))
		if hp != seq[0] {
			seq = append([]string{hp}, seq...)
		}
	}
	f := p.cfg.Frag
	// 分片策略排序：把实测命中率最高的「8段20ms」放第一位。
	ladder := []plan{
		{8, f.Segments, 20, true, false, false, "8段20ms"},
		{4, f.Segments, 30, true, false, false, "4段30ms"},
		{2, f.Segments, 50, true, false, false, "2段50ms"},
		offPlan,
	}
	maxR := 3
	if len(seq) < maxR {
		maxR = len(seq)
	}
	var lastErr error
	for rnd := 0; rnd < maxR; rnd++ {
		if rnd > 0 {
			// 轮次之间退避：连续失败后立刻换 IP 猛打会加深频次限速，
			// 间隔一下再打下一个地址，命中率反而更高。
			select {
			case <-time.After(280 * time.Millisecond):
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		list := []string{seq[rnd]}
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

// diversify 从候选里挑出 n 个尽量落在不同 /16 网段的地址。
//
// 本线路的封禁是成段的：同一 /16 里换一个 IP，表现和原来完全一样。
// 原来按顺序取前 2/前 4 个，很容易全落在一个已封的 /16 里，一轮打完等于
// 只试了一个地址。按网段摊开之后，一轮覆盖 n 个不同段，命中率按段数线性上升。
func diversify(list []string, n int) []string {
	if n <= 0 {
		return nil
	}
	if len(list) <= n {
		return append([]string(nil), list...)
	}
	seen := make(map[string]bool, n)
	out := make([]string, 0, n)
	for _, hp := range list {
		ip := hostPart(hp)
		parts := strings.Split(ip, ".")
		if len(parts) < 2 {
			continue
		}
		seg := parts[0] + "." + parts[1]
		if seen[seg] {
			continue
		}
		seen[seg] = true
		out = append(out, hp)
		if len(out) >= n {
			return out
		}
	}
	// 段数不够就按原顺序补齐，保证候选数量不缩水。
	for _, hp := range list {
		dup := false
		for _, o := range out {
			if o == hp {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, hp)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}

// round 一轮：每个候选用各自错位分配的策略并发完成「连接 + 发送 + 等证书」。
func (p *proxy) round(ctx context.Context, dst string, cands []string, ladder []plan, rnd int, record []byte, sniPos, sniLen int) (net.Conn, []byte, error) {
	rctx, rcancel := context.WithCancel(ctx)
	ch := make(chan raceHit, len(cands))

	for i, t := range cands {
		pl := ladder[(i+rnd*2)%len(ladder)]
		go func(t string, pl plan) {
			// 闸门排队超过 4 秒就放弃这条候选。dial 本身要等 2.5 秒才回 SYN-ACK，
			// 排队上限必须大于它，否则候选还没连上就被判 busy 丢掉。
			select {
			case p.sem <- struct{}{}:
				defer func() { <-p.sem }()
			case <-time.After(4000 * time.Millisecond):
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
				// busy / cancel 只代表这条候选没排上闸门或请求已取消，
				// 与地址本身好坏无关。原来一律 markBad，导致并发一高
				// 健康地址就被成批拉黑 30 秒，池子越用越差、失败越滚越多。
				if v.fail != "" && v.fail != "busy" && v.fail != "cancel" {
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
	//
	// 但弱出口必须降权：它的特征是 ClientHello 被放行、证书被 RST，
	// 拿它转发必然下行 0 字节。不标记的话它 RTT 最低，每轮都会被优先选中，
	// 表现为同一个出口反复出现「退用弱出口 → curl 000」。目标地址本身除外，
	// 它是候选表的第一位，标记了也不会被跳过，只会白白占一个坏名额。
	if weak != nil {
		if hostPart(weak.who) != hostPart(dst) {
			p.st.pool.markBad(hostPart(weak.who))
			p.logf("退用弱出口 %s -> %s (%s)，已降权", dst, weak.who, weak.pln)
		} else {
			p.logf("退用弱出口 %s -> %s (%s)", dst, weak.who, weak.pln)
		}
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
	cctx, cancel := context.WithTimeout(ctx, 6000*time.Millisecond)
	defer cancel()
	start := time.Now()
	// 出站 SYN 先过全局节拍闸，避免并发把一个频次窗口内的谷歌 SYN 打满。
	p.synGate()
	// dial 700ms 在这条线路必然全灭：实测直连同一 IP 要 1.5–2.5 秒才回 SYN-ACK，
	// 700ms 内等不到就判超时，于是「直连通、走模块不通」。放宽到 2500ms。
	cn, err := dial(cctx, target, 2500*time.Millisecond)
	if err != nil {
		return raceHit{who: target, pln: pl.name, fail: "dial " + err.Error()}
	}
	if err := sendPlan(cn, record, sniPos, sniLen, pl); err != nil {
		_ = cn.Close()
		return raceHit{who: target, pln: pl.name, fail: "send " + err.Error()}
	}
	// 首包窗口。线路 RTT 波动到 400ms 以上时，900ms 已经读不到 ServerHello。
	// 不能压到 1500ms 以下：实测压到 1500 后 10 连从 10/10 掉到 5/10，
	// 慢但可用的出口被提前判死。假活靠 relay 的早停来止损，不靠这里卡时间。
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
