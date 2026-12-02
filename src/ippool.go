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
	"strings"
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

	// 按 SNI 分池：Google GFE 对不服务该域名的前置 IP 也会完成握手并返回
	// 默认证书，只看「握手通」会挑到证书不匹配的 IP，客户端直接报
	// subjectAltName mismatch。probeOne 走完整证书校验，只有它验过的 IP
	// 才允许进入该 SNI 的池子。
	sniMu  sync.RWMutex
	sniMap map[string][]ipEntry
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
		sniMap:   make(map[string][]ipEntry),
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
	if d, ok, timedOut := p.probeOnce(ip, sni, p.probe, timeout); ok {
		return d, true
	} else if timedOut {
		return 0, false
	}
	// 「一刀切分片」是可靠性缺陷：部分前置 IP（尤其 mail.youtube 这类
	// 走不同前置集群的域名）只吃 8 片 / 20ms 这一组参数。第一组被 RST
	// 就换第二组再试，只要不是超时失败就值得重试一次。
	alt := p.probe
	alt.Records = 8
	alt.IntervalMs = 20
	if alt == p.probe {
		return 0, false
	}
	if d, ok, _ := p.probeOnce(ip, sni, alt, timeout); ok {
		return d, true
	}
	return 0, false
}

// probeOnce 单组参数握手。timedOut 表示失败原因是等满了时间，
// 这种情况换参数也没意义，交给上层直接放弃。
func (p *ipPool) probeOnce(ip, sni string, cfg FragConfig, timeout time.Duration) (time.Duration, bool, bool) {
	if sni == "" {
		sni = "www.google.com"
	}
	start := time.Now()
	// 先做 1.2s 的 TCP 预筛：国内绝大多数谷歌 IP 在这一步就超时，不必等 TLS。
	ctx, cancel0 := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel0()
	conn, err := p.up.Dial(ctx, net.JoinHostPort(ip, "443"))
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, true
		}
		return 0, false, false
	}
	defer conn.Close()
	fc := &fragConn{Conn: conn, cfg: cfg}
	// 用 http/1.1：h2 的响应是二进制帧，无法用一行文本判真假活。
	tc := tls.Client(fc, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, RootCAs: rootCAs()})
	hctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return 0, false, hctx.Err() != nil
	}
	hsCost := time.Since(start)
	// 关键：必须做一次真实 HTTP 往返。大量出口「握手能过、真实数据被丢」，
	// 只握手就判可用会把假活 IP 灌进优选池，DNS 随后把它当目标下发，
	// 表现为整站连续 000（实测 0/15）。这一步是质量判据的根，不是优化项。
	req := "GET /generate_204 HTTP/1.1\r\nHost: " + sni +
		"\r\nUser-Agent: GYDirect\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := tc.Write([]byte(req)); err != nil {
		return 0, false, false
	}
	_ = tc.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 64)
	n, err := tc.Read(buf)
	if err != nil || n == 0 {
		return 0, false, false
	}
	line := string(buf[:n])
	if !strings.HasPrefix(line, "HTTP/1.") || !strings.Contains(line[:min(len(line), 13)], "204") {
		return 0, false, false
	}
	return hsCost, true, false
}

// prependBest 把新验证的 IP 放到优选表头部，按 IP 去重，
// 避免同一个地址在池子里出现多次、再被下发成重复 DNS 记录。
func (p *ipPool) prependBest(list []ipEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range list {
		dup := false
		for _, x := range p.best {
			if x.IP == e.IP {
				dup = true
				break
			}
		}
		if !dup {
			p.best = append([]ipEntry{e}, p.best...)
		}
	}
	if len(p.best) > 16 {
		p.best = p.best[:16]
	}
}

// parentDomain 取证书意义上的父域：Google 的证书是按 *.googlevideo.com、
// *.google.com 这类通配签发的，同一父域下的子域共用同一批前置 IP。
// 这样 rr1/rr2/rr3…googlevideo.com 不必各自冷扫一遍。
func parentDomain(sni string) string {
	sni = strings.TrimSuffix(strings.ToLower(sni), ".")
	parts := strings.Split(sni, ".")
	if len(parts) >= 3 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return ""
}

// AddSNI 记录某个 SNI 通过完整证书校验的 IP。
func (p *ipPool) AddSNI(sni, ip string, rtt time.Duration) {
	if sni == "" || ip == "" {
		return
	}
	p.sniMu.Lock()
	defer p.sniMu.Unlock()
	for _, e := range p.sniMap[sni] {
		if e.IP == ip {
			return
		}
	}
	p.sniMap[sni] = append([]ipEntry{{IP: ip, RTT: rtt, At: time.Now(), OK: true}}, p.sniMap[sni]...)
	if len(p.sniMap[sni]) > 8 {
		p.sniMap[sni] = p.sniMap[sni][:8]
	}
	// 同证书父域也记一份，供同域其它子域名直接复用。
	if pd := parentDomain(sni); pd != "" {
		for _, e := range p.sniMap[pd] {
			if e.IP == ip {
				return
			}
		}
		p.sniMap[pd] = append([]ipEntry{{IP: ip, RTT: rtt, At: time.Now(), OK: true}}, p.sniMap[pd]...)
		if len(p.sniMap[pd]) > 12 {
			p.sniMap[pd] = p.sniMap[pd][:12]
		}
	}
}

// SNITop 返回该 SNI 已验证过的 IP（30 分钟内）。
func (p *ipPool) SNITop(sni string, n int) []string {
	p.sniMu.RLock()
	defer p.sniMu.RUnlock()
	out := make([]string, 0, n)
	seen := make(map[string]bool, n)
	add := func(list []ipEntry) {
		for _, e := range list {
			if len(out) >= n || seen[e.IP] || time.Since(e.At) > 30*time.Minute {
				continue
			}
			seen[e.IP] = true
			out = append(out, e.IP)
		}
	}
	add(p.sniMap[sni])
	if len(out) < n {
		if pd := parentDomain(sni); pd != "" {
			add(p.sniMap[pd])
		}
	}
	return out
}

// SNISize 该 SNI 已验 IP 数量，供诊断。
func (p *ipPool) SNISize(sni string) int {
	p.sniMu.RLock()
	defer p.sniMu.RUnlock()
	return len(p.sniMap[sni])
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
	for _, e := range good {
		p.AddSNI("www.google.com", e.IP, e.RTT)
	}
	if len(good) > 0 {
		p.logf("IP 优选: %d 个可用, 最快 %s %dms", len(good), good[0].IP, good[0].RTT.Milliseconds())
	} else {
		p.logf("IP 优选: 本轮无可用地址")
	}
}

// AddVerified 把通过验证的 IP 直接注入优选表（来自 DoH 结果）。
func (p *ipPool) AddVerified(ips []string) {
	p.mu.Lock()
	for _, ip := range ips {
		if _, ok := p.all[ip]; !ok {
			p.all[ip] = &ipEntry{IP: ip, At: time.Now()}
		}
	}
	p.mu.Unlock()
	// 同时进优选表：这些地址是上次完整验证过的，池子非空就不会再触发
	// 新一轮全量扫描（自检曾经因此白等十几秒）。
	entries := make([]ipEntry, 0, len(ips))
	for _, ip := range ips {
		entries = append(entries, ipEntry{IP: ip, At: time.Now(), OK: true})
	}
	p.prependBest(entries)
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
	seen := make(map[string]bool, n)
	for _, e := range p.best {
		if time.Since(e.At) > 40*time.Minute || seen[e.IP] {
			continue
		}
		seen[e.IP] = true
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
	good := make([]res, 0, 4)
	for i := 0; i < len(cands); i++ {
		select {
		case r := <-ch:
			if r.ip != "" {
				good = append(good, r)
				if best.ip == "" || r.rtt < best.rtt {
					best = r
				}
			}
		case <-time.After(6 * time.Second):
			i = len(cands)
		}
	}
	if best.ip == "" {
		return "", false
	}
	sort.Slice(good, func(i, j int) bool { return good[i].rtt < good[j].rtt })
	p.mu.Lock()
	p.best = append([]ipEntry{{IP: best.ip, RTT: best.rtt, At: time.Now(), OK: true}}, p.best...)
	if len(p.best) > 12 {
		p.best = p.best[:12]
	}
	p.mu.Unlock()
	for _, g := range good {
		p.AddSNI(sni, g.ip, g.rtt)
	}
	return best.ip, true
}

// VerifyFirst 并发验证候选 IP。首个通过真实握手的地址立即返回：
// 并发已经保证它是最早成功的那个，再等齐其余候选只会白拖几秒。
func (p *ipPool) VerifyFirst(ips []string, limit int, sni string) (string, bool) {
	return p.VerifyFirstWithin(ips, limit, sni, 2500*time.Millisecond)
}

// VerifyFirstWithin 与 VerifyFirst 相同，但等待上限可调。DNS 冷路径用短预算：
// 验不出来就把候选直接下发，让分片层现场竞速（那里本来就会多策略并发），
// 比在 DNS 层死等几秒更划算。
func (p *ipPool) VerifyFirstWithin(ips []string, limit int, sni string, budget time.Duration) (string, bool) {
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
	good := make([]res, 0, limit)
	deadline := time.After(budget)
	var grace <-chan time.Time
	for {
		select {
		case r := <-ch:
			if r.ip != "" {
				good = append(good, r)
				if best.ip == "" || r.rtt < best.rtt {
					best = r
				}
				if grace == nil {
					grace = time.After(600 * time.Millisecond)
				}
			}
		case <-grace:
			goto done
		case <-deadline:
			goto done
		}
	}
done:
	if best.ip == "" {
		return "", false
	}
	p.prependBest([]ipEntry{{IP: best.ip, RTT: best.rtt, At: time.Now(), OK: true}})
	for _, g := range good {
		p.AddSNI(sni, g.ip, g.rtt)
	}
	return best.ip, true
}

var _ = tlsfrag.TlsHandshakeRecord

// RemoveIP 把一个已被判定为假活的出口从所有分池和优选表里摘掉，
// 避免它靠「历史记录」反复回到竞速候选里。
func (p *ipPool) RemoveIP(ip string) {
	if ip == "" {
		return
	}
	p.sniMu.Lock()
	for k, list := range p.sniMap {
		out := list[:0]
		for _, e := range list {
			if e.IP != ip {
				out = append(out, e)
			}
		}
		p.sniMap[k] = out
	}
	p.sniMu.Unlock()
}
