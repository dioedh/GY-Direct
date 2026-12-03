// dns.go 本地 DNS 服务。被 iptables 劫持过来的查询都在这里应答：
//   - 谷歌系 A：交给解析器给出「验证过可用」的地址
//   - 谷歌系 AAAA：返回空，逼应用走 IPv4（本网络到谷歌 IPv6 是黑洞）
//   - 谷歌系其它类型（HTTPS/SVCB 等）：返回 NODATA，避免泄漏真实 AAAA 与 ECH
//   - 非谷歌域：原样转发给系统原有 DNS，完全不影响其它域名的解析
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dnsServer struct {
	cfg  *settings
	res  *resolver
	fw   *firewall
	st   *state
	logf func(string, ...any)

	localMu sync.Mutex
	local   string
	// 非谷歌域的应答缓存。首屏会并发问几十个不同域名（CDN、统计、应用 API），
	// 每个都跨境回源一次，累积起来就是「网页打不开」的直接原因。
	fmu    sync.Mutex
	fcache map[string]fcEntry
}

type fcEntry struct {
	raw []byte
	exp time.Time
}

// forwardCacheMax 非谷歌应答缓存的条目上限，超出直接整体清空，
// 避免长期运行无限增长（内存上限优先于命中率）。
const forwardCacheMax = 2048

func newDNSServer(cfg *settings, res *resolver, fw *firewall, st *state, logf func(string, ...any)) *dnsServer {
	return &dnsServer{cfg: cfg, res: res, fw: fw, st: st, logf: logf,
		fcache: map[string]fcEntry{}}
}

func (s *dnsServer) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if req == nil || len(req.Question) == 0 {
		return
	}
	s.st.inc(&s.st.c.DNSQueries)
	q := req.Question[0]
	name := normalizeName(q.Name)

	if !isGoogle(name) {
		s.forward(w, req)
		return
	}
	s.st.inc(&s.st.c.DNSTarget)

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = false
	resp.RecursionAvailable = true

	switch q.Qtype {
	case dns.TypeA:
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ips, err := s.res.resolveA(ctx, name)
		cancel()
		if err != nil || len(ips) == 0 {
			resp.Rcode = dns.RcodeServerFailure
			_ = w.WriteMsg(resp)
			return
		}
		for _, ip := range ips {
			rr, e := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", dns.Fqdn(name), ip))
			if e == nil {
				resp.Answer = append(resp.Answer, rr)
			}
			s.fw.trackIP(ip)
		}
	default:
		// AAAA 与 HTTPS/SVCB 均回空答案（NOERROR 无记录）。
		resp.Rcode = dns.RcodeSuccess
	}
	_ = w.WriteMsg(resp)
}

// forward 非谷歌查询直接走 DoH 上游。
//
// 不能转给本地 DNS（AdGuard 的 55142 / 系统 53）：那些服务查上游时用的还是 53，
// 会被本模块的劫持规则再拽回 15353，形成「我→它→我」的死循环。实测 85 秒内
// 堆到 8355 次查询，CPU 打满后 TLS 转发全部超时。
func (s *dnsServer) forward(w dns.ResponseWriter, req *dns.Msg) {
	raw, err := req.Pack()
	if err != nil {
		s.replyFail(w, req)
		return
	}
	q := req.Question[0]
	key := fmt.Sprintf("%s|%d", q.Name, q.Qtype)

	// 1) 应答缓存。非谷歌域名重复查询极多，命中即 0 延迟返回。
	now := time.Now()
	s.fmu.Lock()
	if e, ok := s.fcache[key]; ok && now.Before(e.exp) {
		s.fmu.Unlock()
		s.st.inc(&s.st.c.DNSCacheHit)
		var m dns.Msg
		if m.Unpack(e.raw) == nil {
			m.Id = req.Id
			_ = w.WriteMsg(&m)
			return
		}
	} else {
		s.fmu.Unlock()
	}

	// 2) 并行问国内两个 DoH 节点取最快。
	//
	// 这里刻意不回落到本地 55142（AdGuard）：它的上游查询仍走 53，会被我们的
	// 劫持再拽回 15353，形成「我→它→我」死循环。DoH 走 443 不经过 53，安全。
	ch := make(chan *dns.Msg, 4)
	n := 0

	nodes := s.cfg.DoH
	if len(nodes) > 2 {
		nodes = nodes[:2]
	}
	for _, nd := range nodes {
		n++
		go func(nd dohNode) {
			ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
			defer cancel()
			hr, e := http.NewRequestWithContext(ctx, "POST", nd.URL, bytes.NewReader(raw))
			if e != nil {
				ch <- nil
				return
			}
			hr.Header.Set("Content-Type", "application/dns-message")
			hr.Header.Set("Accept", "application/dns-message")
			resp, e := s.res.client(nd).Do(hr)
			if e != nil || resp == nil {
				if resp != nil {
					_ = resp.Body.Close()
				}
				ch <- nil
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 65535))
			_ = resp.Body.Close()
			var m dns.Msg
			if len(body) > 0 && m.Unpack(body) == nil {
				ch <- &m
				return
			}
			ch <- nil
		}(nd)
	}
	for i := 0; i < n; i++ {
		m := <-ch
		if m == nil {
			continue
		}
		// 只有 NOERROR 或 NXDOMAIN 值得缓存，SERVFAIL 缓存会把瞬时故障放大。
		if m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError {
			s.cacheForward(key, m)
		}
		m.Id = req.Id
		_ = w.WriteMsg(m)
		return
	}
	s.replyFail(w, req)
}

// cacheForward 把应答按最小 TTL 缓存（30~300 秒）。
func (s *dnsServer) cacheForward(key string, m *dns.Msg) {
	ttl := 300
	for _, rr := range m.Answer {
		if t := int(rr.Header().Ttl); t < ttl {
			ttl = t
		}
	}
	if ttl < 30 {
		ttl = 30
	}
	if ttl > 300 {
		ttl = 300
	}
	cp := m.Copy()
	cp.Id = 0
	raw, err := cp.Pack()
	if err != nil {
		return
	}
	s.fmu.Lock()
	if len(s.fcache) >= forwardCacheMax {
		s.fcache = map[string]fcEntry{}
	}
	s.fcache[key] = fcEntry{raw: raw, exp: time.Now().Add(time.Duration(ttl) * time.Second)}
	s.fmu.Unlock()
}

func (s *dnsServer) replyFail(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeServerFailure)
	_ = w.WriteMsg(resp)
}

func (s *dnsServer) upstreams() []string {
	s.localMu.Lock()
	if s.local == "" {
		s.local = detectLocalDNS()
	}
	local := s.local
	s.localMu.Unlock()
	out := make([]string, 0, 3)
	if local != "" {
		out = append(out, local)
	}
	return append(out, "223.5.5.5:53", "119.29.29.29:53")
}

// detectLocalDNS 探测本机是否已有 DNS 服务（如 AdGuard Home、OPPO 的 dns_proxyd）。
func detectLocalDNS() string {
	for _, addr := range []string{"127.0.0.1:55142", "127.0.0.1:53", "127.0.0.1:5353"} {
		m := new(dns.Msg)
		m.SetQuestion("www.baidu.com.", dns.TypeA)
		c := &dns.Client{Net: "udp", Timeout: 1200 * time.Millisecond}
		if resp, _, err := c.Exchange(m, addr); err == nil && resp != nil && resp.Rcode == dns.RcodeSuccess {
			return addr
		}
	}
	return ""
}

// start 同步绑定端口。端口被占多半是另一个实例在跑，直接报错退出，
// 避免两个实例同时存活、规则互相覆盖。
func (s *dnsServer) start() (func(), error) {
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

var errNoTarget = errors.New("非接管域名")
