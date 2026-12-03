// exitpool.go 自适应可用出口地址池。
//
// 本线路的可用谷歌地址是动态漂移的：同一地址这一刻握手成功，下一分钟就变黑洞。
// 与其写死锚点，不如把每次「真正握手成功」的出口地址记下来，之后同系统域名优先用它。
// 池子有 TTL 与容量上限，避免长期运行把早已失效的地址一直留在前面。
package main

import (
	"sort"
	"sync"
	"time"
)

const (
	poolTTL     = 10 * time.Minute
	poolMax     = 8
	poolDeliver = 3
	// badTTL 坏地址的首次冷却期。本线路对同一段内的不同谷歌 IP 处置不同，
	// 刚被 RST 或黑洞的地址短时间内不该占用候选名额，让位给别的地址。
	//
	// 但冷却期不能一律取 300 秒：线路抖动会把好出口也判成坏，
	// 一次误判就锁死 5 分钟，池子会被越洗越小（实测掉到只剩 1 个出口，
	// 之后所有连接都只能退回目标本身直连）。改为分级：
	// 首次失败只冷 60 秒，同一地址反复失败才逐步翻倍，上限 300 秒。
	badTTL      = 300 * time.Second
	badTTLFirst = 30 * time.Second
)

type exitEntry struct {
	ip  string
	rtt time.Duration
	exp time.Time
}

type exitPool struct {
	mu   sync.Mutex
	list []exitEntry
	bad  map[string]time.Time
	// badHits 同一地址累计被判坏的次数，用来做分级冷却。
	badHits map[string]int
	// aff 域名亲和：某个 SNI 上次真正传过数据的出口。
	//
	// 本线路的阻断按域名生效：同一个出口 IP 连 www.google.com 正常，
	// 连 play.google.com / drive / maps 就会被针对性 RST。
	// 出口池若全局共享，一个对 www 很好的出口被拿去连 play 就会假活，
	// 进而被全局拉黑，反过来又害了 www。实测 --resolve 直连同一批 IP
	// 全部 302，而模块内却大量「出口假活」，就是这个原因。
	aff map[string]affEntry
	// hostBad 域名维度的坏出口：某个出口对某个 SNI 假活后，
	// 只在该域名下排除它，不牵连它能正常服务的其它域名。
	hostBad map[string]time.Time
}

// hostBadTTL 域名维度坏出口的冷却期，比全局冷却短：
// 域名维度的判断更细，也更容易随线路漂移失效。
const hostBadTTL = 120 * time.Second

func hostBadKey(sni, ip string) string { return sni + "|" + ip }

// markHostBad 记录「该出口对该域名假活」。
func (p *exitPool) markHostBad(sni, ip string) {
	if sni == "" || ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hostBad == nil {
		p.hostBad = map[string]time.Time{}
	}
	p.hostBad[hostBadKey(sni, ip)] = time.Now().Add(hostBadTTL)
}

// isHostBad 该出口是否在该域名下被判定为假活。
func (p *exitPool) isHostBad(sni, ip string) bool {
	if sni == "" || ip == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.hostBad[hostBadKey(sni, ip)]
	return ok && time.Now().Before(t)
}

type affEntry struct {
	ip string
	at time.Time
}

// affTTL 域名亲和记录的有效期。线路可用 IP 会漂移，记录不能长期有效。
const affTTL = 10 * time.Minute

// markAff 记录某域名真正传过数据的出口。
func (p *exitPool) markAff(sni, ip string) {
	if sni == "" || ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.aff == nil {
		p.aff = map[string]affEntry{}
	}
	p.aff[sni] = affEntry{ip: ip, at: time.Now()}
}

// affinity 返回该域名上次真正可用的出口，过期或在冷却中则返回空。
func (p *exitPool) affinity(sni string) string {
	if sni == "" {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.aff[sni]
	if !ok || time.Since(e.at) > affTTL {
		return ""
	}
	if t, bad := p.bad[e.ip]; bad && time.Now().Before(t) {
		return ""
	}
	return e.ip
}

// markBad 记下刚失败的地址，冷却时长按累计失败次数翻倍。
func (p *exitPool) markBad(ip string) {
	if ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bad == nil {
		p.bad = map[string]time.Time{}
	}
	if p.badHits == nil {
		p.badHits = map[string]int{}
	}
	// 上次冷却已经到期，说明中间有一段时间没再出事，计数从头算，
	// 避免长期运行后偶发抖动被历史累计次数直接判成 300 秒。
	if t, ok := p.bad[ip]; ok && time.Now().After(t) {
		delete(p.badHits, ip)
	}
	p.badHits[ip]++
	ttl := badTTLFirst
	for i := 1; i < p.badHits[ip] && ttl < badTTL; i++ {
		ttl *= 2
	}
	if ttl > badTTL {
		ttl = badTTL
	}
	p.bad[ip] = time.Now().Add(ttl)
}

// isBad 该地址是否仍在冷却期。
func (p *exitPool) isBad(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t, ok := p.bad[ip]; ok && time.Now().Before(t) {
		return true
	}
	return false
}

// mark 记录一次真实握手成功的出口地址，最新的排最前。
//
// 注意：这里绝对不能清除 bad 标记。本线路最典型的坏出口是「握手能成功、
// 证书能拿到，但之后上行请求发出去、下行 0 字节」的假活出口
// （实测 172.217.161.76 反复出现）。一旦握手成功就洗白，它会被
// 永远救回候选池，表现为同一个 IP 每轮都被选中、每次 curl 都 000。
// 好出口靠分级冷却回归即可：首次误判只冷 60 秒。
func (p *exitPool) mark(ip string, rtt time.Duration) {
	if ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	kept := p.list[:0]
	for _, e := range p.list {
		if e.ip == ip || now.After(e.exp) {
			continue
		}
		kept = append(kept, e)
	}
	kept = append([]exitEntry{{ip: ip, rtt: rtt, exp: now.Add(poolTTL)}}, kept...)
	if len(kept) > poolMax {
		kept = kept[:poolMax]
	}
	p.list = kept
}

// best 返回当前仍有效的出口地址，最多 poolDeliver 条，按新鲜度排序。
func (p *exitPool) best() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var cand []exitEntry
	for _, e := range p.list {
		if !now.Before(e.exp) {
			continue
		}
		// 冷却期内的地址不再投递：它们握手能过、数据被吞，投出去就是一次 000。
		if t, ok := p.bad[e.ip]; ok && now.Before(t) {
			continue
		}
		cand = append(cand, e)
	}
	// 按握手耗时升序：跨境链路的握手占了首屏的大头，选最快的出口最直接。
	// 未测到 rtt 的排在最后，仍有被选中的机会。
	sort.SliceStable(cand, func(i, j int) bool {
		if cand[i].rtt == 0 {
			return false
		}
		if cand[j].rtt == 0 {
			return true
		}
		return cand[i].rtt < cand[j].rtt
	})
	out := make([]string, 0, poolDeliver)
	for _, e := range cand {
		out = append(out, e.ip)
		if len(out) >= poolDeliver {
			break
		}
	}
	return out
}

// size 状态页展示用。
func (p *exitPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	now := time.Now()
	for _, e := range p.list {
		if now.Before(e.exp) {
			n++
		}
	}
	return n
}
