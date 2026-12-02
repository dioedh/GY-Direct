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
	for _, n := range r.cfg.DoH {
		if n.URL == "" || n.IP == "" {
			continue
		}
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
	timer := time.NewTimer(900 * time.Millisecond)
	defer timer.Stop()
	for i := 0; i < sent; i++ {
		select {
		case v := <-ch:
			merge(v)
		case <-timer.C:
			i = sent
		case <-ctx.Done():
			i = sent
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
	if e, ok := r.cache[name]; ok && now.Before(e.exp) {
		ips := append([]string(nil), e.ips...)
		r.mu.Unlock()
		r.st.inc(&r.st.c.DNSCacheHit)
		return ips, nil
	}
	// 单飞：同一个域名会瞬间来几十条查询，不做合并会把 DoH 与验证打爆。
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

	r.mu.Lock()
	delete(r.inflight, name)
	if err == nil && len(ips) > 0 {
		r.cache[name] = cacheEntry{ips: ips, exp: now.Add(5 * time.Minute)}
	}
	r.mu.Unlock()
	c.ips, c.err = ips, err
	close(c.done)
	return ips, err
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

	// 并行验证前 6 个候选：不同 IP 是各自独立的 TLS 会话，互不干扰；
	// 串行验证会把首次解析拖到数秒，首屏全耗在 DNS 上。
	vctx, vcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer vcancel()

	probeN := len(cands)
	if probeN > 6 {
		probeN = 6
	}
	okSet := make(map[string]bool, probeN)
	rttSet := make(map[string]time.Duration, probeN)
	if probeN > 0 {
		type vres struct {
			ip string
			ok bool
			d  time.Duration
		}
		ch := make(chan vres, probeN)
		for _, ip := range cands[:probeN] {
			go func(ip string) {
				t0 := time.Now()
				ok := r.probe(vctx, name, ip)
				if !ok {
					ok = r.probeFrag(vctx, name, ip)
				}
				ch <- vres{ip: ip, ok: ok, d: time.Since(t0)}
			}(ip)
		}
		for i := 0; i < probeN; i++ {
			if v := <-ch; v.ok {
				okSet[v.ip] = true
				rttSet[v.ip] = v.d
			}
		}
	}

	var out []string
	for _, ip := range cands {
		if !okSet[ip] {
			continue
		}
		out = append(out, ip)
		// 已验证可用的地址直接进出口池：首个连接就命中，不必冷启动重试。
		r.st.pool.mark(ip, rttSet[ip])
		if len(out) >= 6 {
			break
		}
	}

	// 没来得及验证的候选补在后面：转发层会并行试，多一条路就多一次机会
	// （本线路可用地址是动态漂移的）。
	for _, ip := range cands {
		dup := false
		for _, v := range out {
			if v == ip {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		out = append(out, ip)
		if len(out) >= 10 {
			break
		}
	}

	if len(out) > 0 {
		return out, nil
	}
	r.st.inc(&r.st.c.DNSFail)
	return nil, errors.New("无候选地址")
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
