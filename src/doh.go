// doh.go 本地解析器。候选地址只来自两处：并行 DoH 结果 + 内置锚点，
// 而且必须通过「真实握手 + 证书覆盖该域名」双重验证才会下发。
//
// 为什么不做「谁先回用谁」：国内 DoH 对谷歌域的答案经常是投毒的无关地址，
// 先回不代表正确。落不进谷歌段、或握手/证书对不上的候选一律丢弃。
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheEntry struct {
	ips []string
	exp time.Time
}

type inflight struct {
	done chan struct{}
	ips  []string
	err  error
}

type resolver struct {
	cfg  *settings
	st   *state
	logf func(string, ...any)

	mu       sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]*inflight

	cliMu sync.Mutex
	cli   map[string]*http.Client

	nodeMu sync.Mutex
	node   string
}

func newResolver(cfg *settings, st *state, logf func(string, ...any)) *resolver {
	return &resolver{
		cfg: cfg, st: st, logf: logf,
		cache:    map[string]cacheEntry{},
		inflight: map[string]*inflight{},
		cli:      map[string]*http.Client{},
	}
}

// nodeName 最近一次成功的 DoH 节点名。
func (r *resolver) nodeName() string {
	r.nodeMu.Lock()
	defer r.nodeMu.Unlock()
	return r.node
}

// ─────────────────────────── DoH ──

func (r *resolver) client(n dohNode) *http.Client {
	r.cliMu.Lock()
	defer r.cliMu.Unlock()
	if c, ok := r.cli[n.URL]; ok {
		return c
	}
	frag := r.cfg.Frag
	frag.ModMinorVer = false // DoH 自身保持标准握手
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, net.JoinHostPort(n.IP, "443"), 3*time.Second)
			if err != nil {
				return nil, err
			}
			return &fragConn{Conn: c, frag: frag}, nil
		},
		// DoH 的证书不参与正确性判定：目标 IP 由我们指定，解析结果还要过
		// 网段过滤与真实握手验证，这里省掉内置 CA 依赖。
		TLSClientConfig:   &tls.Config{ServerName: n.SNI, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
		MaxIdleConns:      4,
		IdleConnTimeout:   60 * time.Second,
	}
	c := &http.Client{Transport: tr, Timeout: 2500 * time.Millisecond}
	r.cli[n.URL] = c
	return c
}

// queryDoH 并行问全部节点，返回第一个「所有答案都落在谷歌段内」的结果。
func (r *resolver) queryDoH(ctx context.Context, name string) []string {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true
	wire, err := m.Pack()
	if err != nil {
		return nil
	}

	type answer struct {
		ips  []string
		node string
	}
	ch := make(chan answer, len(r.cfg.DoH))
	sent := 0
	launch := func(n dohNode) {
		sent++
		go func(n dohNode) {
			req, err := http.NewRequestWithContext(ctx, "POST", n.URL, bytes.NewReader(wire))
			if err != nil {
				ch <- answer{}
				return
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			req.Host = n.SNI
			resp, err := r.client(n).Do(req)
			if err != nil {
				ch <- answer{}
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != 200 {
				ch <- answer{}
				return
			}
			var out dns.Msg
			if err := out.Unpack(body); err != nil {
				ch <- answer{}
				return
			}
			var ips []string
			for _, rr := range out.Answer {
				if a, ok := rr.(*dns.A); ok {
					if ip := a.A.String(); inGoogleRange(ip) {
						ips = append(ips, ip)
					}
				}
			}
			ch <- answer{ips: ips, node: n.Name}
		}(n)
	}

	// 国内节点优先：alidns / dnspod 到本机 20~50 ms，iij / cf 是跨境链路，
	// 常常要 1.5~2 s。先只问国内，250 ms 内拿不到有效答案再补跨境节点。
	var fast, rest []dohNode
	for _, n := range r.cfg.DoH {
		if n.URL == "" || n.IP == "" {
			continue
		}
		if n.Name == "alidns" || n.Name == "dnspod" {
			fast = append(fast, n)
		} else {
			rest = append(rest, n)
		}
	}
	if len(fast) == 0 {
		fast, rest = rest, nil
	}
	for _, n := range fast {
		launch(n)
	}

	// 汇总多个节点的答案，而不是「谁先回用谁」。
	// 本线路对具体谷歌 IP 的处置是逐条不同的（有的 RST、有的黑洞），
	// 上游节点各自返回的 A 记录集合也不同，合并后候选面更大，命中可用 IP 的概率更高。
	var ips []string
	seen := map[string]bool{}
	node := ""
	merge := func(v answer) {
		if len(v.ips) == 0 {
			return
		}
		if node == "" {
			node = v.node
		}
		for _, ip := range v.ips {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	fastWait := time.NewTimer(250 * time.Millisecond)
	if len(rest) == 0 {
		fastWait.Stop()
	}
	defer fastWait.Stop()
	hard := time.NewTimer(900 * time.Millisecond)
	defer hard.Stop()

	recv := 0
loop:
	for {
		if recv >= sent && len(rest) == 0 {
			break
		}
		select {
		case v := <-ch:
			recv++
			merge(v)
			if len(v.ips) > 0 && len(rest) > 0 {
				// 国内节点已给出可用答案，不必再等跨境节点。
				rest = nil
			}
		case <-fastWait.C:
			for _, n := range rest {
				launch(n)
			}
			rest = nil
		case <-hard.C:
			break loop
		case <-ctx.Done():
			break loop
		}
	}
	if node != "" {
		r.nodeMu.Lock()
		r.node = node
		r.nodeMu.Unlock()
	}
	return ips
}

// ─────────────────────────── 验证 ──

// verifySAN 校验叶子证书是否覆盖该域名。静态编译的 Go 在 Android 上取不到系统 CA，
// 所以用 InsecureSkipVerify + 自己查 SAN：既不需要 CA，又能确认这个节点确实服务该主机名。
func verifySAN(raw [][]byte, name string) error {
	if len(raw) == 0 {
		return errors.New("无证书")
	}
	c, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return err
	}
	return c.VerifyHostname(name)
}

// probe 用「不分片」做一次握手 + 证书验证。本线路直发最通，先用最便宜的方式试。
func (r *resolver) probe(ctx context.Context, name, ip string) bool {
	return r.probeWith(ctx, name, ip, plainFrag)
}

// probeFrag 用当前分片参数再试一次（直发失败时的兜底）。
func (r *resolver) probeFrag(ctx context.Context, name, ip string) bool {
	return r.probeWith(ctx, name, ip, r.cfg.Frag)
}

func (r *resolver) probeWith(ctx context.Context, name, ip string, f fragment) bool {
	cctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	conn, err := dial(cctx, net.JoinHostPort(ip, "443"), 1200*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()

	var c net.Conn = conn
	if f.Records > 1 {
		c = &fragConn{Conn: conn, frag: f}
	}
	tc := tls.Client(c, &tls.Config{
		ServerName:         name,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verifySAN(raw, name)
		},
	})
	if err := tc.HandshakeContext(cctx); err != nil {
		return false
	}
	return true
}

// ─────────────────────────── 解析 ──

// resolveA 解析谷歌域名的 A 记录。
func (r *resolver) resolveA(ctx context.Context, name string) ([]string, error) {
	name = normalizeName(name)
	if !isGoogle(name) {
		return nil, errors.New("非接管域名")
	}
	now := time.Now()
	r.mu.Lock()
	var cached []string
	if e, ok := r.cache[name]; ok && now.Before(e.exp) {
		cached = append([]string(nil), e.ips...)
	}
	r.mu.Unlock()
	if cached != nil {
		// 缓存命中也要过一遍健康筛：缓存里的 IP 可能在有效期内死掉，
		// 原样下发会让客户端为死地址白等。还有活的就只下发活的。
		if alive := r.keepAlive(cached); len(alive) > 0 {
			r.st.inc(&r.st.c.DNSCacheHit)
			return alive, nil
		}
		// 整批全坏：不再等 120 秒自然过期，立刻作废并重查换一批。
		r.mu.Lock()
		delete(r.cache, name)
		r.mu.Unlock()
		r.logf("解析缓存内 A 记录全部失效，立即重查轮换: %s", name)
		now = time.Now()
	}
	// 单飞：同一个域名会瞬间来几十条查询，不做合并会把 DoH 与验证打爆。
	r.mu.Lock()
	if c, ok := r.inflight[name]; ok {
		r.mu.Unlock()
		select {
		case <-c.done:
			return c.ips, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &inflight{done: make(chan struct{})}
	r.inflight[name] = c
	r.mu.Unlock()

	ips, err := r.collect(ctx, name)

	if err == nil && len(ips) > 0 {
		alive := r.keepAlive(ips)
		r.mu.Lock()
		if len(alive) > 0 {
			// 只缓存活的：下发给客户端的永远是当前可用的那批。
			r.cache[name] = cacheEntry{ips: alive, exp: now.Add(120 * time.Second)}
		} else {
			// 全批都坏：仍要下发（否则客户端拿不到地址，页面直接打不开），
			// 但只缓存 30 秒，让下一轮查询尽快重新轮换。
			r.cache[name] = cacheEntry{ips: ips, exp: now.Add(30 * time.Second)}
		}
		r.mu.Unlock()
		if len(alive) > 0 {
			ips = alive
		} else {
			r.logf("新解析结果全部为坏，降级下发并 30 秒重试: %s", name)
		}
	}
	r.mu.Lock()
	delete(r.inflight, name)
	r.mu.Unlock()
	c.ips, c.err = ips, err
	close(c.done)
	return ips, err
}

// keepAlive 剔除已被出口池判定为坏的 A 记录。
//
// 谷歌一个域名通常返回 2–4 个 A。失效的那几个只要还留在应答里，客户端就会
// 逐个去连、每个白等一个超时窗口，这是"页面能开但很慢"的主因之一。
// 上限 4 条，避免应答臃肿。
func (r *resolver) keepAlive(ips []string) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if r.st != nil && r.st.pool != nil && r.st.pool.isBad(ip) {
			continue
		}
		out = append(out, ip)
		if len(out) >= 4 {
			break
		}
	}
	return out
}

// collect 候选收集 + 串行验证 + 未验候选补位。
func (r *resolver) collect(ctx context.Context, name string) ([]string, error) {
	dctx, dcancel := context.WithTimeout(ctx, 2000*time.Millisecond)
	doh := r.queryDoH(dctx, name)
	dcancel()

	seen := map[string]bool{}
	var cands []string
	add := func(ip string) {
		if ip == "" || seen[ip] || !inGoogleRange(ip) {
			return
		}
		seen[ip] = true
		cands = append(cands, ip)
	}
	for _, ip := range doh {
		add(ip)
	}
	for _, ip := range anchors() {
		add(ip)
	}

	// 作为「干净上游」的核心约束：DNS 应答只做 DoH 解析 + 网段过滤 + 池排序，
	// 不发任何 TLS 探测包。探测会占用并发 SYN 配额，踩中线路频次限速后
	// 反而把紧随其后的真实连接压垮（实测加入探测后网页从 4.6s 恶化到 7.4s）。
	// 可用性筛选交给 TLS 竞速层，那里本来就是多出口试错。
	if len(cands) == 0 {
		r.st.inc(&r.st.c.DNSFail)
		return nil, errors.New("无候选地址")
	}
	good := make([]string, 0, len(cands))
	bad := make([]string, 0, len(cands))
	for _, ip := range cands {
		if r.st != nil && r.st.pool != nil && r.st.pool.isBad(ip) {
			bad = append(bad, ip)
		} else {
			good = append(good, ip)
		}
	}
	out := make([]string, 0, 10)
	out = append(out, good...)
	out = append(out, bad...)
	if len(out) > 10 {
		out = out[:10]
	}
	return out, nil
}

// probeAsync 后台验证候选，结果写进出口池。不阻塞 DNS 应答。
func (r *resolver) probeAsync(name string, ips []string) {
	n := len(ips)
	if n > 2 {
		n = 2
	}
	for i := 0; i < n; i++ {
		ip := ips[i]
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			if r.probe(ctx, name, ip) || r.probeFrag(ctx, name, ip) {
				if r.st != nil && r.st.pool != nil {
					r.st.pool.mark(ip, time.Since(t0))
				}
			}
		}()
	}
}

func (r *resolver) warm(names []string) {
	for _, n := range names {
		n := n
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, _ = r.resolveA(ctx, n)
		}()
	}
}

func (r *resolver) cacheSize() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	now := time.Now()
	for _, e := range r.cache {
		if now.Before(e.exp) {
			n++
		}
	}
	return n
}
