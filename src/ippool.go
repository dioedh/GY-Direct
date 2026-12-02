// ippool.go: Google 前置 IP 优选池。
// 背景：国内 DNS 对 google 域名返回污染地址，海外 DoH 的 IP 本身又常被黑洞。
// 做法：在 Google 官方段内并发探测「TCP 通 + 带真实 SNI 的 TLS 握手通」的 IP，
// 只把验证通过的 IP 交给系统；Google GFE 按 SNI 选证书，因此任意可用前置 IP 都能服务任意谷歌域名。
package main

import (
	"context"
	"crypto/tls"
	"math/rand"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
)

type ipEntry struct {
	IP  string
	RTT time.Duration
	At  time.Time
	OK  bool
}

type ipPool struct {
	mu    sync.RWMutex
	best  []ipEntry
	all   map[string]*ipEntry
	probe FragConfig
	seeds []string
	cidrs []string
	idx   int
	logf  func(string, ...any)

	up       *dialer
	probeSem chan struct{}
}

func newIPPool(cfg *Config, up *dialer, logf func(string, ...any)) *ipPool {
	p := &ipPool{
		all:      make(map[string]*ipEntry),
		probe:    cfg.Fragment,
		seeds:    append([]string(nil), cfg.IPSeeds...),
		cidrs:    append([]string(nil), cfg.GoogleCIDR...),
		logf:     logf,
		up:       up,
		probeSem: make(chan struct{}, 96),
	}
	for _, s := range p.seeds {
		p.all[s] = &ipEntry{IP: s}
	}
	return p
}

// candidates 生成一轮待探测地址：已优选 + 种子 + 段内随机采样。
func (p *ipPool) candidates(limit int) []string {
	p.mu.RLock()
	out := make([]string, 0, limit)
	for _, e := range p.best {
		out = append(out, e.IP)
	}
	p.mu.RUnlock()
	out = append(out, p.seeds...)
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })

	// 段内随机采样：GFE 在这些段内密度较高，随机几十个就能命中。
	for _, cidr := range p.cidrs {
		if len(out) >= limit {
			break
		}
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		base := ip.To4()
		if base == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		hostBits := bits - ones
		if hostBits <= 0 {
			continue
		}
		for i := 0; i < 6 && len(out) < limit; i++ {
			r := rand.Int63n(int64(1) << uint(hostBits))
			v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
			v += uint32(r)
			cand := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
			out = append(out, cand)
		}
	}
	return out
}

// probeOne 用真实 SNI 做一次分片 TLS 握手，成功才算可用。
func (p *ipPool) probeOne(ip, sni string, timeout time.Duration) (time.Duration, bool) {
	if sni == "" {
		sni = "www.google.com"
	}
	start := time.Now()
	// 先做 1.2s 的 TCP 预筛：国内绝大多数谷歌 IP 在这一步就超时，不必等 TLS。
	ctx, cancel0 := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel0()
	conn, err := p.up.Dial(ctx, net.JoinHostPort(ip, "443"))
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	fc := &fragConn{Conn: conn, cfg: p.probe}
	tc := tls.Client(fc, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, RootCAs: rootCAs()})
	ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return 0, false
	}
	return time.Since(start), true
}

// Refresh 一轮探测，更新优选表。
func (p *ipPool) Refresh(limit int) {
	cands := p.candidates(limit)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		good []ipEntry
	)
	for _, ip := range cands {
		wg.Add(1)
		p.probeSem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-p.probeSem }()
			rtt, ok := p.probeOne(ip, "www.google.com", 2500*time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			if ok {
				good = append(good, ipEntry{IP: ip, RTT: rtt, At: time.Now(), OK: true})
			}
		}(ip)
	}
	wg.Wait()
	sort.Slice(good, func(i, j int) bool { return good[i].RTT < good[j].RTT })
	if len(good) > 8 {
		good = good[:8]
	}
	p.mu.Lock()
	for _, e := range good {
		p.all[e.IP] = &ipEntry{IP: e.IP, RTT: e.RTT, At: time.Now(), OK: true}
	}
	if len(good) > 0 {
		p.best = good
	}
	p.mu.Unlock()
	if len(good) > 0 {
		p.logf("IP 优选: %d 个可用, 最快 %s %dms", len(good), good[0].IP, good[0].RTT.Milliseconds())
	} else {
		p.logf("IP 优选: 本轮无可用地址")
	}
}

// AddVerified 把通过验证的 IP 直接注入优选表（来自 DoH 结果）。
func (p *ipPool) AddVerified(ips []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ip := range ips {
		if _, ok := p.all[ip]; !ok {
			p.all[ip] = &ipEntry{IP: ip, At: time.Now()}
		}
	}
}

// Best 取当前最优 IP，轮询前三个以摊开负载；超过 10 分钟的旧结果不再直接采信。
func (p *ipPool) Best() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.best) == 0 || time.Since(p.best[0].At) > 40*time.Minute {
		return "", false
	}
	n := len(p.best)
	if n > 5 {
		n = 5
	}
	e := p.best[p.idx%n]
	p.idx++
	return e.IP, true
}

// Top 返回前 n 个已验证 IP，供 DNS 一次下发多个候选，让浏览器自己换着连。
func (p *ipPool) Top(n int) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, 0, n)
	for _, e := range p.best {
		if time.Since(e.At) > 40*time.Minute {
			continue
		}
		out = append(out, e.IP)
		if len(out) >= n {
			break
		}
	}
	return out
}

func (p *ipPool) Size() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.best)
}

func (p *ipPool) List() []ipEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]ipEntry(nil), p.best...)
}

// Run 后台周期优选。
func (p *ipPool) Run(stop <-chan struct{}) {
	p.Refresh(120)
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			p.Refresh(120)
		}
	}
}

// EnsureWarm 池里没有可用地址时，现场扫一轮兜底（约 2-4 秒）。
func (p *ipPool) EnsureWarm() {
	if p.Size() >= 3 {
		return
	}
	p.Refresh(100)
}

// ScanForSNI 针对指定 SNI 现场扫一轮：先用池里与 DoH 给的候选，再随机采样，
// 返回第一个（最快）握得通的地址并写入池。国内封锁是「IP+SNI」双维度，必须按域名验。
func (p *ipPool) ScanForSNI(sni string, extra []string, n int) (string, bool) {
	cands := make([]string, 0, n+len(extra))
	seen := map[string]bool{}
	add := func(ip string) {
		if ip != "" && !seen[ip] && len(cands) < n {
			seen[ip] = true
			cands = append(cands, ip)
		}
	}
	for _, ip := range extra {
		add(ip)
	}
	p.mu.RLock()
	for _, e := range p.best {
		add(e.IP)
	}
	p.mu.RUnlock()
	for _, c := range p.candidates(n) {
		add(c)
	}

	type res struct {
		ip  string
		rtt time.Duration
	}
	ch := make(chan res, len(cands))
	for _, ip := range cands {
		go func(ip string) {
			p.probeSem <- struct{}{}
			defer func() { <-p.probeSem }()
			rtt, ok := p.probeOne(ip, sni, 2500*time.Millisecond)
			if ok {
				ch <- res{ip, rtt}
				return
			}
			ch <- res{"", 0}
		}(ip)
	}
	var best res
	for i := 0; i < len(cands); i++ {
		r := <-ch
		if r.ip != "" && (best.ip == "" || r.rtt < best.rtt) {
			best = r
		}
	}
	if best.ip == "" {
		return "", false
	}
	p.mu.Lock()
	p.best = append([]ipEntry{{IP: best.ip, RTT: best.rtt, At: time.Now(), OK: true}}, p.best...)
	if len(p.best) > 12 {
		p.best = p.best[:12]
	}
	p.mu.Unlock()
	return best.ip, true
}

// VerifyFirst 并发验证候选 IP，返回最快通过真实握手的一个。
func (p *ipPool) VerifyFirst(ips []string, limit int, sni string) (string, bool) {
	if len(ips) == 0 {
		return "", false
	}
	if limit > len(ips) {
		limit = len(ips)
	}
	type res struct {
		ip  string
		rtt time.Duration
	}
	ch := make(chan res, limit)
	for _, ip := range ips[:limit] {
		go func(ip string) {
			rtt, ok := p.probeOne(ip, sni, 2*time.Second)
			if ok {
				ch <- res{ip, rtt}
				return
			}
			ch <- res{"", 0}
		}(ip)
	}
	var best res
	got := 0
	deadline := time.After(4 * time.Second)
	for i := 0; i < limit; i++ {
		select {
		case r := <-ch:
			if r.ip != "" {
				got++
				if best.ip == "" || r.rtt < best.rtt {
					best = r
				}
			}
		case <-deadline:
			i = limit
		}
	}
	if best.ip == "" {
		return "", false
	}
	p.mu.Lock()
	p.best = append([]ipEntry{{IP: best.ip, RTT: best.rtt, At: time.Now(), OK: true}}, p.best...)
	if len(p.best) > 8 {
		p.best = p.best[:8]
	}
	p.mu.Unlock()
	return best.ip, true
}

var _ = tlsfrag.TlsHandshakeRecord
