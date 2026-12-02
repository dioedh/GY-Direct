// status.go: 运行状态与统计，供 WebUI 实时读取。
package main

import (
	"sync"
	"sync/atomic"
	"time"
)

type stats struct {
	start time.Time

	DNSQueries  int64
	DNSGoogle   int64
	DNSFail     int64
	DNSCacheHit int64
	TLSConns    int64
	TLSFrag     int64
	TLSFail     int64
	BytesUp     int64
	BytesDown   int64

	sniMu   sync.Mutex
	lastSNI string
	lastErr string
}

func newStats() *stats { return &stats{start: time.Now()} }

func (s *stats) inc(p *int64) { atomic.AddInt64(p, 1) }

func (s *stats) setSNI(v string) {
	s.sniMu.Lock()
	s.lastSNI = v
	s.sniMu.Unlock()
}

func (s *stats) setErr(v string) {
	s.sniMu.Lock()
	s.lastErr = v
	s.sniMu.Unlock()
}

func (s *stats) Snapshot() (sni, lastErr string) {
	s.sniMu.Lock()
	defer s.sniMu.Unlock()
	return s.lastSNI, s.lastErr
}

// Status 是 WebUI 拉取的完整状态。
type Status struct {
	Version     string     `json:"version"`
	Running     bool       `json:"running"`
	UptimeSec   int64      `json:"uptime_s"`
	DNSQueries  int64      `json:"dns_queries"`
	DNSGoogle   int64      `json:"dns_google"`
	DNSFail     int64      `json:"dns_fail"`
	DNSCacheHit int64      `json:"dns_cache_hit"`
	TLSConns    int64      `json:"tls_conns"`
	TLSFrag     int64      `json:"tls_frag"`
	TLSFail     int64      `json:"tls_fail"`
	TrackedIP   int        `json:"tracked_ip"`
	DoHNode     string     `json:"doh_node"`
	PoolSize    int        `json:"pool_size"`
	BestIP      string     `json:"best_ip"`
	LastSNI     string     `json:"last_sni"`
	LastError   string     `json:"last_error"`
	Fragment    FragConfig `json:"fragment"`
	QUICBlock   bool       `json:"quic_block"`
	HTTPRedir   bool       `json:"http_redirect"`
	ConfigPath  string     `json:"config_path"`
}

func buildStatus(st *stats, cfg *Config, nfCount int, doh string, poolSize int, bestIP string) Status {
	sni, lastErr := st.Snapshot()
	return Status{
		Version:     binVersion, // 一律以当前二进制为准，避免配置里残留旧版号
		Running:     true,
		UptimeSec:   int64(time.Since(st.start).Seconds()),
		DNSQueries:  atomic.LoadInt64(&st.DNSQueries),
		DNSGoogle:   atomic.LoadInt64(&st.DNSGoogle),
		DNSFail:     atomic.LoadInt64(&st.DNSFail),
		DNSCacheHit: atomic.LoadInt64(&st.DNSCacheHit),
		TLSConns:    atomic.LoadInt64(&st.TLSConns),
		TLSFrag:     atomic.LoadInt64(&st.TLSFrag),
		TLSFail:     atomic.LoadInt64(&st.TLSFail),
		TrackedIP:   nfCount,
		DoHNode:     doh,
		PoolSize:    poolSize,
		BestIP:      bestIP,
		LastSNI:     sni,
		LastError:   lastErr,
		Fragment:    cfg.Fragment,
		QUICBlock:   cfg.QUICBlock,
		HTTPRedir:   cfg.HTTPRedirect,
		ConfigPath:  configPath,
	}
}
