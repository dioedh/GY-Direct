// dns.go: 本地 DNS。只有命中 Google 域名才走 DoH 拿真实 IP（防污染），
// 其它域名原样转发给原上游，完全不干预；AAAA 对 Google 返回空，避免走被封的 IPv6。
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SnishaperTeam/snishaper-core/gfwlist"
	"github.com/miekg/dns"
)

type cacheEnt struct {
	ips []string
	exp time.Time
}

type resolver struct {
	mu      sync.Mutex
	cache   map[string]cacheEnt
	lastOK  int
	wmu     sync.Mutex
	warming map[string]bool
	cfg     *Config
	st      *stats
	pool    *ipPool
	up      *dialer
	dohFrag FragConfig
	logf    func(string, ...any)
}

func newResolver(cfg *Config, st *stats, pool *ipPool, up *dialer, logf func(string, ...any)) *resolver {
	f := cfg.Fragment
	f.ModMinorVer = false // DoH 自身不改 TLS 版本字节，保持标准握手
	return &resolver{cache: make(map[string]cacheEnt), warming: make(map[string]bool), cfg: cfg, st: st, pool: pool, up: up, dohFrag: f, logf: logf}
}

func (r *resolver) dohClient(node DoHNode) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := r.up.Dial(ctx, net.JoinHostPort(node.IP, "443"))
			if err != nil {
				return nil, err
			}
			return &fragConn{Conn: c, cfg: r.dohFrag}, nil
		},
		TLSClientConfig:   &tls.Config{ServerName: node.SNI, MinVersion: tls.VersionTLS12, RootCAs: rootCAs()},
		ForceAttemptHTTP2: true,
		MaxIdleConns:      4,
		IdleConnTimeout:   90 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}
}

var dohClients sync.Map // node.URL -> *http.Client

func (r *resolver) getClient(node DoHNode) *http.Client {
	if v, ok := dohClients.Load(node.URL); ok {
		return v.(*http.Client)
	}
	c := r.dohClient(node)
	dohClients.Store(node.URL, c)
	return c
}

// exchange 走一轮多节点 DoH，返回任一成功响应。
func (r *resolver) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	wire, err := m.Pack()
	if err != nil {
		return nil, "", err
	}
	nodes := r.cfg.DoH
	n := len(nodes)
	var lastErr error
	for i := 0; i < n; i++ {
		idx := (r.lastOK + i) % n
		node := nodes[idx]
		if node.URL == "" || node.IP == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "POST", node.URL, bytes.NewReader(wire))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		req.Host = node.SNI
		resp, err := r.getClient(node).Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			lastErr = fmt.Errorf("%s status=%d err=%v", node.Name, resp.StatusCode, err)
			continue
		}
		out := new(dns.Msg)
		if err := out.Unpack(body); err != nil {
			lastErr = err
			continue
		}
		r.mu.Lock()
		r.lastOK = idx
		r.mu.Unlock()
		return out, node.Name, nil
	}
	return nil, "", lastErr
}

// ResolveA 解析 A 记录，缓存 5 分钟。
func (r *resolver) ResolveA(ctx context.Context, name string) ([]string, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	now := time.Now()
	r.mu.Lock()
	if e, ok := r.cache[name]; ok && now.Before(e.exp) {
		ips := append([]string(nil), e.ips...)
		r.mu.Unlock()
		return ips, nil
	}
	r.mu.Unlock()

	// 先按「该域名自己的 SNI」解析验证。以前这里直接把 pool.Top(4) 发给
	// 所有域名，导致 YouTube 拿到 google 搜索验过的 IP、换成 youtube SNI
	// 就被 RST（封锁是 IP+SNI 双维度），表现为视频站 0.6s 全 000。
	ips, err := r.refine(name, 6*time.Second)
	if err == nil && len(ips) > 0 {
		return ips, nil
	}

	// 兜底：池子里若有验证过的地址，先给浏览器，别让它干等。
	if r.pool != nil {
		if top := r.pool.Top(4); len(top) > 0 {
			r.mu.Lock()
			r.cache[name] = cacheEnt{ips: top, exp: now.Add(10 * time.Minute)}
			r.mu.Unlock()
			r.warm(name)
			return top, nil
		}
	}
	if err != nil {
		r.st.inc(&r.st.DNSFail)
		return nil, err
	}
	return ips, nil
}

// warm 在后台按域名自己的 SNI 精修结果，成功就顶掉快路径给的临时缓存。
func (r *resolver) warm(name string) {
	r.wmu.Lock()
	if r.warming[name] {
		r.wmu.Unlock()
		return
	}
	r.warming[name] = true
	r.wmu.Unlock()
	go func() {
		defer func() {
			r.wmu.Lock()
			delete(r.warming, name)
			r.wmu.Unlock()
		}()
		if _, err := r.refine(name, 60*time.Second); err != nil {
			r.logf("后台精修 %s 失败: %v", name, err)
		}
	}()
}

// refine 走一轮 DoH 取候选 + 按该域名 SNI 现验，成功写入 30 分钟缓存。
func (r *resolver) refine(name string, budget time.Duration) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true
	resp, node, err := r.exchange(ctx, m)
	var dohIPs []string
	if err == nil {
		for _, ans := range resp.Answer {
			if a, ok := ans.(*dns.A); ok && r.inGoogle(a.A) {
				dohIPs = append(dohIPs, a.A.String())
			}
		}
	}
	// 谷歌封锁是「IP + SNI」双维度：只有用该域名自己的 SNI 验过的 IP 才可靠。
	if r.pool != nil {
		if len(dohIPs) > 0 {
			if ip, ok := r.pool.VerifyFirst(dohIPs, 2, name); ok {
				r.store(name, []string{ip})
				return []string{ip}, nil
			}
		}
		if ip, ok := r.pool.ScanForSNI(name, dohIPs, 8); ok {
			ips := []string{ip}
			for _, extra := range r.pool.Top(3) {
				if extra != ip {
					ips = append(ips, extra)
				}
			}
			r.store(name, ips)
			return ips, nil
		}
	}
	if len(dohIPs) > 0 {
		// SNI 验证没结果时，至少把能 TCP 连通的候选交给浏览器；下发给浏览器
		// 一排死 IP 会让它卡满超时，代理侧再换 IP 也来不及。
		if alive := tcpAlive(dohIPs, 1500*time.Millisecond); len(alive) > 0 {
			r.store(name, alive)
			return alive, nil
		}
	}
	if r.pool != nil {
		if tops := r.pool.Top(4); len(tops) > 0 {
			r.store(name, tops)
			return tops, nil
		}
	}
	if len(dohIPs) > 0 {
		// 拿不到「已验过」的地址时，仍把 DoH 真实 A 记录交给浏览器和代理侧的
		// dialBest 去试，比直接 SERVFAIL 更可用（YouTube CDN IP 经常只有部分可用）。
		r.store(name, dohIPs)
		return dohIPs, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("解析结果不可信 (%s)", node)
}

func (r *resolver) store(name string, ips []string) {
	r.mu.Lock()
	r.cache[name] = cacheEnt{ips: ips, exp: time.Now().Add(30 * time.Minute)}
	r.mu.Unlock()
}

// inGoogle 只接受落在 Google 官方段内的地址，污染结果（如 185.45.5.35）会被丢弃。
func (r *resolver) inGoogle(ip net.IP) bool {
	for _, c := range r.cfg.GoogleCIDR {
		_, n, err := net.ParseCIDR(c)
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *resolver) Node() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastOK < len(r.cfg.DoH) {
		return r.cfg.DoH[r.lastOK].Name
	}
	return ""
}

// dnsSrv 本地 DNS 服务。
type dnsSrv struct {
	cfg    *Config
	set    *gfwlist.GFWList
	res    *resolver
	nf     *nf
	st     *stats
	logf   func(string, ...any)
	upIdx  int
	upMu   sync.Mutex
}

func newDNSSrv(cfg *Config, res *resolver, nf *nf, st *stats, logf func(string, ...any)) *dnsSrv {
	g := gfwlist.NewGFWList()
	_, _ = g.LoadFromReader(strings.NewReader(strings.Join(cfg.GoogleDomain, "\n")))
	return &dnsSrv{cfg: cfg, set: g, res: res, nf: nf, st: st, logf: logf}
}

func (s *dnsSrv) isGoogle(name string) bool { return s.set.IsBlocked(name) }

func (s *dnsSrv) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	s.st.inc(&s.st.DNSQueries)
	if len(req.Question) != 1 {
		s.forward(w, req)
		return
	}
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	if !s.isGoogle(name) {
		s.forward(w, req)
		return
	}
	s.st.inc(&s.st.DNSGoogle)

	switch q.Qtype {
	case dns.TypeAAAA:
		// 明确返回空：让客户端走 IPv4，避免 IPv6 路径被黑洞时的长时间等待。
		m := new(dns.Msg)
		m.SetReply(req)
		m.RecursionAvailable = true
		_ = w.WriteMsg(m)
		return
	case dns.TypeA:
		ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
		defer cancel()
		ips, err := s.res.ResolveA(ctx, name)
		if err != nil {
			s.logf("DoH 解析失败 %s: %v", name, err)
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		m := new(dns.Msg)
		m.SetReply(req)
		m.RecursionAvailable = true
		for _, ip := range ips {
			rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, ip))
			if err == nil {
				m.Answer = append(m.Answer, rr)
			}
			s.nf.TrackIP(ip)
		}
		_ = w.WriteMsg(m)
		return
	default:
		// 其它类型（CNAME 等）交给 DoH 原样返回。
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		resp, _, err := s.res.exchange(ctx, req)
		if err != nil {
			m := new(dns.Msg)
			m.SetRcode(req, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		resp.Id = req.Id
		_ = w.WriteMsg(resp)
	}
}

// forward 非 Google 域名一律走 DoH 转发。
// 不能再落回 UDP 53：本模块把 53 全量劫持到自身，回落到 53 会形成自环；
// 同时 DoH 顺带屏蔽运营商 DNS 污染，国内域名由阿里/腾讯 DoH 就近返回。
func (s *dnsSrv) forward(w dns.ResponseWriter, req *dns.Msg) {
	// 先把非谷歌查询交回本机 AdGuard（若存在），保住它原有的广告过滤能力。
	// 源端口固定 53535，与 iptables 的 --sport 53535 RETURN 配对，避免被自身的
	// 53/55142 劫持再次抓走形成自环。
	if len(s.cfg.UpstreamDNS) > 0 {
		la := s.cfg.UpstreamDNS[0]
		if strings.HasPrefix(la, "127.0.0.1:") && !strings.HasSuffix(la, ":53") {
			c := &dns.Client{Net: "udp", Timeout: 2500 * time.Millisecond, Dialer: fixedPortDialer(2500*time.Millisecond, 53535)}
			if resp, _, err := c.Exchange(req, la); err == nil && resp != nil {
				resp.Id = req.Id
				_ = w.WriteMsg(resp)
				return
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	resp, _, err := s.res.exchange(ctx, req)
	if err == nil && resp != nil {
		resp.Id = req.Id
		_ = w.WriteMsg(resp)
		return
	}
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeServerFailure)
	_ = w.WriteMsg(m)
}

// detectLocalDNS 探测机器上已有的本地 DNS（如 AdGuard Home），
// 让非谷歌查询继续走它，保留原有广告过滤能力。
func detectLocalDNS() string {
	for _, addr := range []string{"127.0.0.1:55142", "127.0.0.1:53"} {
		m := new(dns.Msg)
		m.SetQuestion("www.baidu.com.", dns.TypeA)
		c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond,
			Dialer: markedDialer(1500 * time.Millisecond)}
		if resp, _, err := c.Exchange(m, addr); err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess {
			return addr
		}
	}
	return ""
}

func (s *dnsSrv) start() (func(), error) {
	// 先同步 bind：端口被占（多半是另一个实例）时直接报错退出，
	// 避免两个实例同时存活、规则互相覆盖、状态显示错乱。
	pc, err := net.ListenPacket("udp4", s.cfg.DNSListen)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp4", s.cfg.DNSListen)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	udp := &dns.Server{PacketConn: pc, Handler: s, UDPSize: 4096}
	tcp := &dns.Server{Listener: l, Handler: s}
	go func() {
		if err := udp.ActivateAndServe(); err != nil {
			s.logf("DNS/UDP 退出: %v", err)
		}
	}()
	go func() {
		if err := tcp.ActivateAndServe(); err != nil {
			s.logf("DNS/TCP 退出: %v", err)
		}
	}()
	return func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	}, nil
}

// tcpAlive 并发探测候选地址 443 端口是否可建立 TCP 连接，返回可达的子集。
func tcpAlive(ips []string, timeout time.Duration) []string {
	out := make([]string, 0, len(ips))
	ch := make(chan string, len(ips))
	for _, ip := range ips {
		go func(ip string) {
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "443"), timeout)
			if err != nil {
				ch <- ""
				return
			}
			c.Close()
			ch <- ip
		}(ip)
	}
	for range ips {
		if ip := <-ch; ip != "" {
			out = append(out, ip)
		}
	}
	return out
}
