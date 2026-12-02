// conncache.go: 连接侧持久化缓存。
// 目的：内存缓存一重启就空，冷启动每次都要重新走一轮 DoH（实测近 5 秒），
// 用户首屏干等。这里把「域名 -> 已验证 IP」与「SNI -> 最近握手成功的出口 IP」
// 落盘，开机直接复用，只在 TTL 到期或连接失败时才重查。
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type diskDNS struct {
	IPs []string `json:"ips"`
	Exp int64    `json:"exp"` // unix 秒
}

type connCache struct {
	mu    sync.Mutex
	path  string
	DNS   map[string]diskDNS `json:"dns"`
	Straw map[string]string  `json:"straw"` // sni -> 最近一次握手成功的 IP
	Plan  map[string]int     `json:"plan"`  // sni -> 最近一次成功的分片策略（原始序号）
	dirty bool
	logf  func(string, ...any)
}

// diskTTL 是落盘条目的有效期。比内存 TTL 长，让重启后有货可用；
// 失效的 IP 会在握手竞速阶段被自然淘汰，不会造成额外阻塞。
const diskTTL = 6 * time.Hour

func newConnCache(path string, logf func(string, ...any)) *connCache {
	c := &connCache{path: path, DNS: map[string]diskDNS{}, Straw: map[string]string{}, Plan: map[string]int{}, logf: logf}
	b, err := os.ReadFile(path)
	if err == nil {
		if e := json.Unmarshal(b, c); e == nil {
			if c.DNS == nil {
				c.DNS = map[string]diskDNS{}
			}
			if c.Straw == nil {
				c.Straw = map[string]string{}
			}
			if c.Plan == nil {
				c.Plan = map[string]int{}
			}
			now := time.Now().Unix()
			for k, v := range c.DNS {
				if v.Exp <= now || len(v.IPs) == 0 {
					delete(c.DNS, k)
				}
			}
			logf("连接缓存已加载: 域名 %d 个, 胜出出口 %d 条", len(c.DNS), len(c.Straw))
		}
	}
	return c
}

// Get 取未过期的域名缓存。
func (c *connCache) Get(name string) ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.DNS[name]
	if !ok || e.Exp <= time.Now().Unix() || len(e.IPs) == 0 {
		return nil, false
	}
	return append([]string(nil), e.IPs...), true
}

// SetDNS 记一条域名缓存，带容量上限，防止无限膨胀。
func (c *connCache) SetDNS(name string, ips []string, ttl time.Duration) {
	if name == "" || len(ips) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DNS[name] = diskDNS{IPs: append([]string(nil), ips...), Exp: time.Now().Add(ttl).Unix()}
	if len(c.DNS) > 512 {
		n := 0
		for k := range c.DNS {
			if n >= 128 {
				break
			}
			delete(c.DNS, k)
			n++
		}
	}
	c.dirty = true
}

// Straw 返回某个 SNI 最近一次握手成功的出口 IP。
func (c *connCache) GetStraw(sni string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Straw[sni]
}

// SetStraw 记住某个 SNI 的胜出出口，下次直接优先用它，省掉一轮全量竞速。
func (c *connCache) SetStraw(sni, ip string) {
	if sni == "" || ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Straw[sni] == ip {
		return
	}
	c.Straw[sni] = ip
	if len(c.Straw) > 256 {
		n := 0
		for k := range c.Straw {
			if n >= 64 {
				break
			}
			delete(c.Straw, k)
			n++
		}
	}
	c.dirty = true
}

// GetPlan 返回某个 SNI 上次成功的分片策略序号。
func (c *connCache) GetPlan(sni string) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.Plan[sni]
	return v, ok
}

// SetPlan 记住分片策略：重启后第一包就能用对参数，不必从默认组试起。
func (c *connCache) SetPlan(sni string, idx int) {
	if sni == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.Plan[sni]; ok && old == idx {
		return
	}
	c.Plan[sni] = idx
	if len(c.Plan) > 256 {
		n := 0
		for k := range c.Plan {
			if n >= 64 {
				break
			}
			delete(c.Plan, k)
			n++
		}
	}
	c.dirty = true
}

// DropStrawIP 删掉所有指向该 IP 的差异化记忆（出口被判假活时用）。
func (c *connCache) DropStrawIP(ip string) {
	if ip == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	hit := false
	for k, v := range c.Straw {
		if v == ip {
			delete(c.Straw, k)
			hit = true
		}
	}
	if hit {
		c.dirty = true
	}
}

// StrawAll 返回全部「SNI -> 胜出出口」快照。
// 启动时用它把磁盘记忆灌进各 SNI 分池，否则重启后第一包仍要现场扫一轮。
func (c *connCache) StrawAll() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.Straw))
	for k, v := range c.Straw {
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

// All 返回全部未过期条目（只读快照），供自检等一次性流程复用。
func (c *connCache) All() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().Unix()
	out := make(map[string][]string, len(c.DNS))
	for k, v := range c.DNS {
		if v.Exp <= now || len(v.IPs) == 0 {
			continue
		}
		out[k] = append([]string(nil), v.IPs...)
	}
	return out
}

// Run 周期落盘；收到停止信号时做最后一次落盘。
func (c *connCache) Run(stop <-chan struct{}) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			c.Flush()
			return
		case <-t.C:
			c.Flush()
		}
	}
}

// Flush 原子写盘（先写 .tmp 再 rename），不需要单独加锁顺序。
func (c *connCache) Flush() {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return
	}
	b, err := json.Marshal(struct {
		DNS   map[string]diskDNS `json:"dns"`
		Straw map[string]string  `json:"straw"`
		Plan  map[string]int     `json:"plan"`
	}{c.DNS, c.Straw, c.Plan})
	c.dirty = false
	path := c.path
	c.mu.Unlock()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		if c.logf != nil {
			c.logf("连接缓存建目录失败: %v", err)
		}
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		if c.logf != nil {
			c.logf("连接缓存写盘失败: %v", err)
		}
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		if c.logf != nil {
			c.logf("连接缓存改名失败: %v", err)
		}
	}
	// 写盘成功后不落日志，避免刷屏；失败才记。
}
