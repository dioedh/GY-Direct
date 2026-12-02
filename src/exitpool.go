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
	// badTTL 坏地址的冷却期。本线路对同一段内的不同谷歌 IP 处置不同，
	// 刚被 RST 或黑洞的地址短时间内不该占用候选名额，让位给别的地址。
	badTTL = 90 * time.Second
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
}

// markBad 记下刚失败的地址。
func (p *exitPool) markBad(ip string) {
	if ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bad == nil {
		p.bad = map[string]time.Time{}
	}
	p.bad[ip] = time.Now().Add(badTTL)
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
