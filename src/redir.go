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

	mu    sync.RWMutex
	frag  FragConfig
	up    *dialer
	ln    net.Listener
	pool  *ipPool
	cache *connCache

	// 每个 SNI 记住「哪组分片策略成功过」，下次直接用它打头，
	// 不必每次都从默认策略试起再逐组回退。
	planMu  sync.RWMutex
	planMap map[string]int
	cc      *connCache
	// badMap 记录「握手能过、但真实数据立刻被重置」的假活出口，
	// 限时拉黑，避免它被当成可用出口反复复用（表现为整站全 000）。
	badMap map[string]time.Time
	badMu  sync.Mutex
}

func newRedir(cfg *Config, st *stats, up *dialer, pool *ipPool, logf func(string, ...any)) *redir {
	return &redir{cfg: cfg, st: st, logf: logf, frag: cfg.Fragment, up: up, pool: pool,
		planMap: make(map[string]int), badMap: make(map[string]time.Time)}
}

// dialBest 并发竞速拨号：同时向 DNS 给的地址和池内其他谷歌 IP 发起连接，
// 谁先连上就用谁，其余立即关闭。串行逐个试会让第一个死 IP 白占 3s，
// 候选一多就超出浏览器等待窗口，表现为整站超时；并发后总耗时接近单个 RTT。
func (r *redir) dialBest(ctx context.Context, dst, port string) (net.Conn, error) {
	if r.up.cfg.Enabled || r.pool == nil {
		return r.up.Dial(ctx, dst)
	}
	var targets []string
	if !r.isBad(hostOnly(dst)) {
		targets = append(targets, dst)
	}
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
	// 只有「原样转发」的分支才需要先拨号；TLS 正常路径由 raceHandshake
	// 自己建连，预先拨一次纯属浪费一个 RTT。
	plain := func() {
		up, derr := r.dialBest(ctx, dst, port)
		if derr != nil {
			r.st.inc(&r.st.TLSFail)
			c.Close()
			return
		}
		r.st.inc(&r.st.TLSConns)
		if _, err := up.Write(record); err != nil {
			up.Close()
			c.Close()
			return
		}
		relay(c, up)
	}

	if r.up.cfg.Enabled && !r.cfg.FragAfterUp {
		// 走远端出口时分片不产生实际作用，避免无谓改写。
		plain()
		return
	}
	// 非 TLS 握手记录（如中间有代理明文协商）：原样转发，不干预。
	if len(record) < 6 || record[0] != tlsfrag.TlsHandshakeRecord {
		plain()
		return
	}

	_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(record)
	if err != nil || sniPos <= 0 || sniLen <= 0 {
		// 无 SNI 或解析失败：直接转发，保证可用性优先。
		plain()
		return
	}

	sni := ""
	if sniPos+sniLen <= len(record) {
		sni = string(record[sniPos : sniPos+sniLen])
	}

	r.st.setSNI(sni)
	conn, first, who, herr := r.raceHandshake(ctx, dst, port, record, sniPos, sniLen)
	if herr != nil {
		r.st.inc(&r.st.TLSFail)
		r.logf("所有候选与策略均失败 %s (%s): %v", dst, sni, herr)
		c.Close()
		return
	}
	r.st.inc(&r.st.TLSConns)
	r.st.inc(&r.st.TLSFrag)
	if _, werr := c.Write(first); werr != nil {
		conn.Close()
		c.Close()
		return
	}
	// 出口是否可信，必须以「真的跑通一段会话」为准：早期版本握手一成功就
	// 写进 straw，结果假活出口被永久记住，整站反复 000。
	// 判据只认「发了请求、却一个响应字节都没回来且连接立刻断了」。
	// 不能按上行字节数判断：正常短请求（如 generate_204）上行也只有几百字节，
	// 按字节数判会误杀好出口。慢而不死的出口也不拉黑，那是线路问题不是假活。
	upBytes, downBytes, alive, rst := relayStats(c, conn)
	// 两类假活都拉黑：①发完请求一个响应字节都没回来；②刚回了很少数据就被
	// RST（半假活，客户端表现为拿到半截响应后失败）。正常小节流量的请求以
	// FIN 收尾，不会命中 RST 分支，所以不会误杀。
	if upBytes > 0 && rst && alive < 3*time.Second && downBytes < 8192 {
		r.markBad(hostOnly(who))
		r.logf("出口半假活已拉黑 %s (%s) 上行=%dB 下行=%dB 存活=%v", hostOnly(who), sni, upBytes, downBytes, alive)
		return
	}
	if upBytes > 0 && downBytes == 0 && alive < 1500*time.Millisecond {
		r.markBad(hostOnly(who))
		r.logf("出口假活已拉黑 %s (%s) 上行=%dB 下行=0 存活=%v", hostOnly(who), sni, upBytes, alive)
		return
	}
	if r.cache != nil && sni != "" && who != "" {
		r.cache.SetStraw(sni, hostOnly(who))
	}
}

// tryOne 对单个地址做一次「分片 ClientHello + 首响应 + 40ms 存活确认」。
// 超时压到 900ms：已验证出口正常 300ms 内就能出首包，超时说明它已经废了，
// 早一点回退到并发竞速，用户少等。
func (r *redir) tryOne(ctx context.Context, addr string, record []byte, sniPos, sniLen int) (net.Conn, []byte, bool) {
	cctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	cn, err := r.up.Dial(cctx, addr)
	if err != nil {
		return nil, nil, false
	}
	cfg := r.current()
	if err := tlsfrag.SendRecords(cn, record, sniPos, sniLen,
		cfg.Records, cfg.Segments, cfg.OOB, cfg.OOBEx, cfg.ModMinorVer,
		cfg.HeaderSplit, cfg.AltRecordVer, time.Duration(cfg.IntervalMs)*time.Millisecond); err != nil {
		cn.Close()
		return nil, nil, false
	}
	_ = cn.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
	buf := make([]byte, 4096)
	n, err := cn.Read(buf)
	if err != nil || n == 0 {
		_ = cn.SetReadDeadline(time.Time{})
		cn.Close()
		return nil, nil, false
	}
	first := append([]byte(nil), buf[:n]...)
	_ = cn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	more := make([]byte, 8192)
	got := 0
	for got < len(more) {
		n2, e2 := cn.Read(more[got:])
		got += n2
		if e2 != nil {
			if te, ok := e2.(net.Error); ok && te.Timeout() {
				break
			}
			_ = cn.SetReadDeadline(time.Time{})
			cn.Close()
			return nil, nil, false
		}
	}
	_ = cn.SetReadDeadline(time.Time{})
	return cn, append(first, more[:got]...), true
}

// isBad 判断某个出口是否在假活黑名单里（10 分钟自动过期）。
func (r *redir) isBad(ip string) bool {
	if ip == "" {
		return false
	}
	r.badMu.Lock()
	defer r.badMu.Unlock()
	t, ok := r.badMap[ip]
	if !ok {
		return false
	}
	if time.Now().After(t) {
		delete(r.badMap, ip)
		return false
	}
	return true
}

// markBad 把假活出口拉黑 10 分钟；同时清掉指向它的 straw 记忆，
// 否则下次仍会优先选中它。
func (r *redir) markBad(ip string) {
	if ip == "" {
		return
	}
	r.badMu.Lock()
	if len(r.badMap) > 128 {
		for k := range r.badMap {
			delete(r.badMap, k)
			if len(r.badMap) <= 64 {
				break
			}
		}
	}
	r.badMap[ip] = time.Now().Add(10 * time.Minute)
	if r.pool != nil {
		r.pool.RemoveIP(ip)
	}
	r.badMu.Unlock()
	if r.cache != nil {
		r.cache.DropStrawIP(ip)
	}
}

// raceHandshake 端到端竞速：对每个候选 IP 并行完成 TCP 连接 + 分片 ClientHello +
// 等待上游首个响应字节，谁先真正握手成功就用谁。只按 TCP 连通性选路会挑中
// 「连得上但 SNI 被丢」的 IP，表现为连上却一直超时。
func (r *redir) raceHandshake(ctx context.Context, dst, port string, record []byte, sniPos, sniLen int) (net.Conn, []byte, string, error) {
	sni := ""
	if sniPos+sniLen > 0 && sniPos+sniLen <= len(record) {
		sni = string(record[sniPos : sniPos+sniLen])
	}
	targets := []string{dst}
	seen := map[string]bool{hostOnly(dst): true}
	// 候选数自适应：磁盘里已记下这个域名能用的出口，就只发 2 条（原目标 + 记忆出口），
	// 少两条并发连接、握手更快结束；没有记忆时才发 4 条扩大命中面。
	// 两种情况下目标数都 >= 3，多策略回退链依然完整，不影响稳定性。
	candN := 4
	if r.pool != nil {
		for _, ip := range r.pool.SNITop(sni, candN+2) {
			if ip == "" || seen[ip] || r.isBad(ip) {
				continue
			}
			seen[ip] = true
			targets = append(targets, net.JoinHostPort(ip, port))
		}
		// 该域名还没有验证过的出口：现场用完整证书校验扫一轮，
		// 只把「证书对得上这个 SNI」的 IP 拿来竞速。
		if len(targets) <= 1 {
			if ip, ok := r.pool.ScanForSNI(sni, nil, 6); ok && ip != "" && !seen[ip] {
				seen[ip] = true
				targets = append(targets, net.JoinHostPort(ip, port))
			}
		}
	}
	// 注意：不要「只发已验证出口」的快速路径。实测该策略会把某个质量不够的
	// 记忆出口锁死成唯一选择，一旦它半死，整站连续 0 成功（0/15）。
	// 出口质量必须靠并发竞速 + 失败拉黑来保证，不能靠历史记忆独占。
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
	// 该域名上次用第几组策略成功的，就把它提到最前面。
	// 注意这里用 order 保存「原始序号」：早期版本直接交换 plans 数组后把
	// 交换后的下标写回记忆，导致永远记成 0 号，下次又退回默认组，白试一轮。
	order := make([]int, len(plans))
	for i := range order {
		order[i] = i
	}
	if sni != "" {
		want, ok := -1, false
		r.planMu.RLock()
		want, ok = r.planMap[sni]
		r.planMu.RUnlock()
		if !ok && r.cc != nil {
			want, ok = r.cc.GetPlan(sni)
		}
		if ok && want > 0 && want < len(order) {
			order[0], order[want] = order[want], order[0]
		}
	}
	type hr struct {
		c   net.Conn
		b   []byte
		who string
		err error
	}
	var lastErr error
	for pi, oi := range order {
		p := plans[oi]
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
				if err != nil || n == 0 {
					_ = cn.SetReadDeadline(time.Time{})
					cn.Close()
					ch <- hr{who: t, err: err}
					return
				}
				first := append([]byte(nil), buf[:n]...)
				// 40ms 存活确认：真出口在 ServerHello 之后会紧接着发 Certificate
				// 等握手下文，或者干脆保持连接；假活出口会在这段时间内 RST/EOF。
				// 只有「真的断了」才判死，读超时说明连接还活着，照常交付。
				// 因此正常连接几乎不增加开销，只有坏出口会被当场换掉。
				_ = cn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				more := make([]byte, 8192)
				got := 0
				dead := false
				for got < len(more) {
					n2, e2 := cn.Read(more[got:])
					got += n2
					if e2 != nil {
						if te, ok := e2.(net.Error); ok && te.Timeout() {
							break
						}
						dead = true
						break
					}
				}
				_ = cn.SetReadDeadline(time.Time{})
				if dead {
					cn.Close()
					ch <- hr{who: t, err: errors.New("出口假活，握手后被重置")}
					return
				}
				first = append(first, more[:got]...)
				select {
				case ch <- hr{c: cn, b: first, who: t}:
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
			if sni != "" {
				r.planMu.Lock()
				r.planMap[sni] = oi
				r.planMu.Unlock()
				if r.cc != nil {
					r.cc.SetPlan(sni, oi)
				}
			}
			return v.c, v.b, v.who, nil
		}
		rcancel()
	}
	if lastErr == nil {
		lastErr = errors.New("全部候选握手失败")
	}
	return nil, nil, "", lastErr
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
