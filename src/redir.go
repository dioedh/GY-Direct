// redir.go: 透明 TLS 接管。只接收被 iptables 重定向过来的 Google 目的连接，
// 取原始目的地址直连，读到 ClientHello 后按 snishaper-core 的 tlsfrag 算法分片发送，
// 其余字节原样双向转发。分片失败自动回退为原样转发，绝不比直连更差。
package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
	"golang.org/x/sys/unix"
)

const soOriginalDst = 80

type redir struct {
	cfg  *Config
	st   *stats
	logf func(string, ...any)

	mu   sync.RWMutex
	frag FragConfig
	up   *dialer
	ln   net.Listener
	pool *ipPool
}

func newRedir(cfg *Config, st *stats, up *dialer, pool *ipPool, logf func(string, ...any)) *redir {
	return &redir{cfg: cfg, st: st, logf: logf, frag: cfg.Fragment, up: up, pool: pool}
}

// dialBest 并发竞速拨号：同时向 DNS 给的地址和池内其他谷歌 IP 发起连接，
// 谁先连上就用谁，其余立即关闭。串行逐个试会让第一个死 IP 白占 3s，
// 候选一多就超出浏览器等待窗口，表现为整站超时；并发后总耗时接近单个 RTT。
func (r *redir) dialBest(ctx context.Context, dst, port string) (net.Conn, error) {
	if r.up.cfg.Enabled || r.pool == nil {
		return r.up.Dial(ctx, dst)
	}
	targets := []string{dst}
	seen := map[string]bool{hostOnly(dst): true}
	for _, ip := range r.pool.Top(8) {
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		targets = append(targets, net.JoinHostPort(ip, port))
	}
	if len(targets) == 1 {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return r.up.Dial(cctx, dst)
	}

	type res struct {
		t  string
		c  net.Conn
		er error
	}
	ch := make(chan res, len(targets))
	rctx, rcancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(rctx, 3*time.Second)
			defer cancel()
			c, err := r.up.Dial(cctx, t)
			if err != nil {
				ch <- res{t: t, er: err}
				return
			}
			select {
			case ch <- res{t: t, c: c}:
			case <-rctx.Done():
				c.Close()
			}
		}(t)
	}
	go func() { wg.Wait(); close(ch) }()

	var lastErr error
	for v := range ch {
		if v.c == nil {
			lastErr = v.er
			continue
		}
		rcancel()
		if hostOnly(v.t) != hostOnly(dst) {
			r.logf("并发竞速选中 %s（原目的 %s）", v.t, dst)
		}
		// 排空其余成功的连接并关闭，避免泄漏。
		go func() {
			for x := range ch {
				if x.c != nil {
					x.c.Close()
				}
			}
		}()
		return v.c, nil
	}
	if lastErr == nil {
		lastErr = errors.New("无可用上游地址")
	}
	r.logf("全部候选 IP 不可达 %s: %v", dst, lastErr)
	return nil, lastErr
}

func hostOnly(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 {
		return addr[:i]
	}
	return addr
}

func (r *redir) setFrag(f FragConfig) {
	r.mu.Lock()
	r.frag = f
	r.mu.Unlock()
}

func (r *redir) current() FragConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.frag
}

func (r *redir) start() error {
	ln, err := net.Listen("tcp4", r.cfg.TLSListen)
	if err != nil {
		return err
	}
	r.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.handle(c)
		}
	}()
	return nil
}

func (r *redir) stop() {
	if r.ln != nil {
		_ = r.ln.Close()
	}
}

func (r *redir) handle(c net.Conn) {
	defer func() {
		if v := recover(); v != nil {
			r.logf("连接处理 panic: %v", v)
			c.Close()
		}
	}()

	dst, ok := originalDst(c)
	if !ok {
		r.logf("无法取得原始目的地址，直接关闭")
		c.Close()
		return
	}
	if !strings.Contains(dst, ":") || strings.HasPrefix(dst, "127.") {
		c.Close()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	port := dst[strings.LastIndex(dst, ":")+1:]
	if port == "80" {
		// 明文 HTTP 不做任何改写，纯转发（同样在拨号失败时换 IP）。
		up, err := r.dialBest(ctx, dst, port)
		if err != nil {
			r.st.inc(&r.st.TLSFail)
			c.Close()
			return
		}
		r.st.inc(&r.st.TLSConns)
		relay(c, up)
		return
	}

	// 先读首个 TLS 记录，再决定连哪台机器：ClientHello 已在手，
	// 换 IP 不影响后续分片发送。
	record, err := tlsfrag.ReadInitialTLSRecord(c)
	if err != nil {
		c.Close()
		return
	}
	up, err := r.dialBest(ctx, dst, port)
	if err != nil {
		r.st.inc(&r.st.TLSFail)
		c.Close()
		return
	}
	r.st.inc(&r.st.TLSConns)

	if r.up.cfg.Enabled && !r.cfg.FragAfterUp {
		// 走远端出口时分片不产生实际作用，避免无谓改写。
		if _, err := up.Write(record); err != nil {
			up.Close()
			c.Close()
			return
		}
		relay(c, up)
		return
	}
	// 非 TLS 握手记录（如中间有代理明文协商）：原样转发，不干预。
	if len(record) < 6 || record[0] != tlsfrag.TlsHandshakeRecord {
		if _, err := up.Write(record); err != nil {
			up.Close()
			c.Close()
			return
		}
		relay(c, up)
		return
	}

	_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(record)
	if err != nil || sniPos <= 0 || sniLen <= 0 {
		// 无 SNI 或解析失败：直接转发，保证可用性优先。
		if _, err := up.Write(record); err != nil {
			up.Close()
			c.Close()
			return
		}
		relay(c, up)
		return
	}

	sni := ""
	if sniPos+sniLen <= len(record) {
		sni = string(record[sniPos : sniPos+sniLen])
	}

	r.st.setSNI(sni)
	conn, first, herr := r.raceHandshake(ctx, dst, port, record, sniPos, sniLen)
	if herr != nil {
		r.st.inc(&r.st.TLSFail)
		r.logf("所有候选与策略均失败 %s (%s): %v", dst, sni, herr)
		up.Close()
		c.Close()
		return
	}
	up.Close() // raceHandshake 自建连接，原连接不再使用
	r.st.inc(&r.st.TLSConns)
	r.st.inc(&r.st.TLSFrag)
	if _, werr := c.Write(first); werr != nil {
		conn.Close()
		c.Close()
		return
	}
	relay(c, conn)
}

// raceHandshake 端到端竞速：对每个候选 IP 并行完成 TCP 连接 + 分片 ClientHello +
// 等待上游首个响应字节，谁先真正握手成功就用谁。只按 TCP 连通性选路会挑中
// 「连得上但 SNI 被丢」的 IP，表现为连上却一直超时。
func (r *redir) raceHandshake(ctx context.Context, dst, port string, record []byte, sniPos, sniLen int) (net.Conn, []byte, error) {
	targets := []string{dst}
	seen := map[string]bool{hostOnly(dst): true}
	if r.pool != nil {
		for _, ip := range r.pool.Top(8) {
			if ip == "" || seen[ip] {
				continue
			}
			seen[ip] = true
			targets = append(targets, net.JoinHostPort(ip, port))
		}
	}
	type plan struct {
		rec, seg, iv           int
		oob, oobex, mm, hs, ar bool
		name                   string
	}
	cfg := r.current()
	plans := []plan{
		{cfg.Records, cfg.Segments, cfg.IntervalMs, cfg.OOB, cfg.OOBEx, cfg.ModMinorVer, cfg.HeaderSplit, cfg.AltRecordVer, "当前"},
		{8, cfg.Segments, 20, false, false, true, false, false, "8段20ms"},
		{16, cfg.Segments, 12, false, false, true, false, false, "16段12ms"},
		{4, cfg.Segments, 60, false, false, true, true, false, "header拆分"},
	}
	type hr struct {
		c   net.Conn
		b   []byte
		who string
		err error
	}
	var lastErr error
	for pi, p := range plans {
		if pi > 0 && len(targets) < 2 {
			break
		}
		rctx, rcancel := context.WithCancel(ctx)
		ch := make(chan hr, len(targets))
		var wg sync.WaitGroup
		for _, t := range targets {
			wg.Add(1)
			go func(t string) {
				defer wg.Done()
				cctx, cc := context.WithTimeout(rctx, 3*time.Second)
				cn, err := r.up.Dial(cctx, t)
				cc()
				if err != nil {
					ch <- hr{who: t, err: err}
					return
				}
				if err := tlsfrag.SendRecords(cn, record, sniPos, sniLen, p.rec, p.seg,
					p.oob, p.oobex, p.mm, p.hs, p.ar,
					time.Duration(p.iv)*time.Millisecond); err != nil {
					cn.Close()
					ch <- hr{who: t, err: err}
					return
				}
				_ = cn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
				buf := make([]byte, 4096)
				n, err := cn.Read(buf)
				_ = cn.SetReadDeadline(time.Time{})
				if err != nil || n == 0 {
					cn.Close()
					ch <- hr{who: t, err: err}
					return
				}
				select {
				case ch <- hr{c: cn, b: append([]byte(nil), buf[:n]...), who: t}:
				case <-rctx.Done():
					cn.Close()
				}
			}(t)
		}
		go func() { wg.Wait(); close(ch) }()
		for v := range ch {
			if v.c == nil {
				if v.err != nil {
					lastErr = v.err
				}
				continue
			}
			rcancel()
			go func() {
				for x := range ch {
					if x.c != nil {
						x.c.Close()
					}
				}
			}()
			if pi > 0 || hostOnly(v.who) != hostOnly(dst) {
				r.logf("握手竞速成功 %s -> %s（%s）", dst, v.who, p.name)
			}
			return v.c, v.b, nil
		}
		rcancel()
	}
	if lastErr == nil {
		lastErr = errors.New("全部候选握手失败")
	}
	return nil, nil, lastErr
}

// originalDst 通过 SO_ORIGINAL_DST 取 REDIRECT 之前的原始目标。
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
		// sa.Port 在内存里是网络序字节，被当作主机序 uint16 读出，需换回。
		port = int(sa.Port>>8 | sa.Port<<8)
		found = true
	})
	if !found || ip == nil || port <= 0 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(ip.String(), itoa(port)), true
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [6]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
