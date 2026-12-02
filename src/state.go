// state.go 运行计数与状态快照。状态每秒落盘一次，页面与 CLI 都从这份快照读。
package main

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type counters struct {
	DNSQueries  int64
	DNSTarget   int64
	DNSCacheHit int64
	DNSFail     int64
	TLSConns    int64
	TLSFrag     int64
	TLSFail     int64
}

type state struct {
	c counters

	mu      sync.Mutex
	lastSNI string
	start   time.Time
	pool    *exitPool
}

func newState() *state {
	return &state{start: time.Now(), pool: &exitPool{}}
}

func (s *state) inc(p *int64) { atomic.AddInt64(p, 1) }

func (s *state) setSNI(v string) {
	s.mu.Lock()
	s.lastSNI = v
	s.mu.Unlock()
}

func (s *state) sni() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSNI
}

// ─────────────────────────── 状态快照 ──

type fragStatus struct {
	Records     int  `json:"records"`
	Segments    int  `json:"segments"`
	IntervalMs  int  `json:"interval_ms"`
	ModMinorVer bool `json:"mod_minor_ver"`
	HeaderSplit bool `json:"header_split"`
}

type status struct {
	Version      string     `json:"version"`
	Running      bool       `json:"running"`
	UptimeSec    int64      `json:"uptime_s"`
	DNSQueries   int64      `json:"dns_queries"`
	DNSTarget    int64      `json:"dns_target"`
	DNSCacheHit  int64      `json:"dns_cache_hit"`
	DNSFail      int64      `json:"dns_fail"`
	TLSConns     int64      `json:"tls_conns"`
	TLSFrag      int64      `json:"tls_frag"`
	TLSFail      int64      `json:"tls_fail"`
	TrackedIP    int        `json:"tracked_ip"`
	DoHNode      string     `json:"doh_node"`
	LastSNI      string     `json:"last_sni"`
	CacheSize    int        `json:"cache_size"`
	ExitPool     int        `json:"exit_pool"`
	Fragment     fragStatus `json:"fragment"`
	QUICBlock    bool       `json:"quic_block"`
	HTTPRedirect bool       `json:"http_redirect"`
	AnchorCount  int        `json:"google_anchors"`
	CIDRCount    int        `json:"google_cidrs"`
}

func (s *state) snapshot(cfg *settings, tracked int, dohNode string, cacheSize int, running bool) status {
	return status{
		Version:      appVersion,
		Running:      running,
		UptimeSec:    int64(time.Since(s.start).Seconds()),
		DNSQueries:   atomic.LoadInt64(&s.c.DNSQueries),
		DNSTarget:    atomic.LoadInt64(&s.c.DNSTarget),
		DNSCacheHit:  atomic.LoadInt64(&s.c.DNSCacheHit),
		DNSFail:      atomic.LoadInt64(&s.c.DNSFail),
		TLSConns:     atomic.LoadInt64(&s.c.TLSConns),
		TLSFrag:      atomic.LoadInt64(&s.c.TLSFrag),
		TLSFail:      atomic.LoadInt64(&s.c.TLSFail),
		TrackedIP:    tracked,
		DoHNode:      dohNode,
		LastSNI:      s.sni(),
		CacheSize:    cacheSize,
		ExitPool:     s.pool.size(),
		Fragment:     fragStatus{cfg.Frag.Records, cfg.Frag.Segments, cfg.Frag.IntervalMs, cfg.Frag.ModMinorVer, cfg.Frag.HeaderSplit},
		QUICBlock:    cfg.QUICBlock,
		HTTPRedirect: cfg.HTTPRedirect,
		AnchorCount:  len(cfg.Anchors),
		CIDRCount:    len(googleV4),
	}
}

// readStatus 读状态文件；心跳超过 30s 视为已死，避免页面显示假在线。
func readStatus(path string) (status, error) {
	var st status
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	if st.Running {
		if fi, e := os.Stat(path); e == nil && time.Since(fi.ModTime()) > 30*time.Second {
			st.Running = false
		}
	}
	return st, nil
}
