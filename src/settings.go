// settings.go 配置层。只装「需要按环境调整」的参数：端口、日志、DoH 上游、
// 分片档位、开关、锚点。域名与网段不在这里，它们在 knowledge.go。
package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
)

// dataDir 模块数据目录。与上一代保持一致，升级时直接覆盖，不留两份配置。
const dataDir = "/data/adb/googledirect"

const (
	defaultDNSPort = "15353"
	defaultTLSPort = "18081"
	defaultAPIPort = "18082"
)

// dohNode 一个加密 DNS 上游：IP 用于直连，SNI 用于握手。
type dohNode struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	IP   string `json:"ip"`
	SNI  string `json:"sni"`
}

// fragment 与 snishaper-core/tlsfrag 的参数一一对应。
type fragment struct {
	Records      int  `json:"records"`
	Segments     int  `json:"segments"`
	IntervalMs   int  `json:"interval_ms"`
	ModMinorVer  bool `json:"mod_minor_ver"`
	HeaderSplit  bool `json:"header_split"`
	AltRecordVer bool `json:"alt_record_ver"`
}

// settings 全量可调参数。
type settings struct {
	Version      string    `json:"version"`
	DNSListen    string    `json:"dns_listen"`
	TLSListen    string    `json:"tls_listen"`
	StatusPath   string    `json:"status_path"`
	LogPath      string    `json:"log_path"`
	LogMaxKB     int       `json:"log_max_kb"`
	LogKeep      int       `json:"log_keep"`
	DoH          []dohNode `json:"doh"`
	Frag         fragment  `json:"fragment"`
	QUICBlock    bool      `json:"quic_block"`
	HTTPRedirect bool      `json:"http_redirect"`
	MaxTrackedIP int       `json:"max_tracked_ip"`
	Anchors      []string  `json:"google_anchors"`
}

func controlPath() string       { return dataDir + "/run/control.sock" }
func defaultStatusPath() string { return dataDir + "/run/status.json" }
func defaultLogPath() string    { return dataDir + "/log/gdirect.log" }

func settingsFile() string {
	if v := os.Getenv("GAC_CONFIG"); v != "" {
		return v
	}
	return dataDir + "/config.json"
}

func (s *settings) statusFile() string {
	if s != nil && s.StatusPath != "" {
		return s.StatusPath
	}
	return defaultStatusPath()
}

func (s *settings) logFile() string {
	if s != nil && s.LogPath != "" {
		return s.LogPath
	}
	return defaultLogPath()
}

// factorySettings 出厂参数。
func factorySettings() *settings {
	return &settings{
		Version:      appVersion,
		DNSListen:    "127.0.0.1:" + defaultDNSPort,
		TLSListen:    "127.0.0.1:" + defaultTLSPort,
		StatusPath:   defaultStatusPath(),
		LogPath:      defaultLogPath(),
		LogMaxKB:     512,
		LogKeep:      2,
		QUICBlock:    true,
		HTTPRedirect: true,
		MaxTrackedIP: 512,
		DoH: []dohNode{
			{Name: "alidns", URL: "https://dns.alidns.com/dns-query", IP: "223.5.5.5", SNI: "dns.alidns.com"},
			{Name: "dnspod", URL: "https://doh.pub/dns-query", IP: "1.12.12.12", SNI: "doh.pub"},
			{Name: "iij", URL: "https://public.dns.iij.jp/dns-query", IP: "103.2.57.5", SNI: "iij.jp"},
			{Name: "cf", URL: "https://cloudflare-dns.com/dns-query", IP: "104.16.248.249", SNI: "cloudflare-dns.com"},
		},
		Frag:    fragment{Records: 4, Segments: 1, IntervalMs: 50, ModMinorVer: true},
		Anchors: append([]string(nil), googleAnchor...),
	}
}

var (
	settingsMu sync.RWMutex
	live       = factorySettings()
)

// loadSettings 读盘。缺失或损坏都写出出厂配置后继续，避免「配置坏了模块就起不来」。
func loadSettings(path string) (*settings, error) {
	s := factorySettings()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if e := saveSettings(path, s); e != nil {
				return nil, e
			}
			publish(s)
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		if e := saveSettings(path, s); e != nil {
			return nil, e
		}
		publish(s)
		return s, nil
	}
	s.repair()
	publish(s)
	return s, nil
}

func saveSettings(path string, s *settings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// repair 只兜底可调参数，不碰域名与网段。
func (s *settings) repair() {
	d := factorySettings()
	s.DNSListen = loopback(s.DNSListen, defaultDNSPort)
	s.TLSListen = loopback(s.TLSListen, defaultTLSPort)
	if s.StatusPath == "" {
		s.StatusPath = d.StatusPath
	}
	if s.LogPath == "" {
		s.LogPath = d.LogPath
	}
	if s.LogMaxKB <= 0 {
		s.LogMaxKB = d.LogMaxKB
	}
	if s.LogKeep <= 0 {
		s.LogKeep = d.LogKeep
	}
	if len(s.DoH) == 0 {
		s.DoH = d.DoH
	}
	if s.Frag.Records <= 0 {
		s.Frag.Records = d.Frag.Records
	}
	if s.Frag.Segments <= 0 {
		s.Frag.Segments = d.Frag.Segments
	}
	if s.Frag.IntervalMs < 0 {
		s.Frag.IntervalMs = d.Frag.IntervalMs
	}
	if len(s.Anchors) == 0 {
		s.Anchors = d.Anchors
	}
	if s.MaxTrackedIP <= 0 {
		s.MaxTrackedIP = d.MaxTrackedIP
	}
}

// loopback 强制监听回环。iptables REDIRECT 只送本机流量进来，
// 绑 0.0.0.0 等于把 DNS 与接管口暴露给整个局域网。
func loopback(addr, defPort string) string {
	if addr == "" {
		return "127.0.0.1:" + defPort
	}
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return "127.0.0.1:" + port
	}
	return "127.0.0.1:" + defPort
}

func liveSettings() *settings {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	c := *live
	return &c
}

func publish(s *settings) {
	settingsMu.Lock()
	live = s
	settingsMu.Unlock()
}

// anchors 返回当前锚点表。
func anchors() []string { return liveSettings().Anchors }

// hostPart 从 host:port 取 host。
func hostPart(addr string) string {
	if i := lastColon(addr); i > 0 {
		return addr[:i]
	}
	return addr
}

func lastColon(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return i
		}
	}
	return -1
}

// portPart 从 host:port 取 port。
func portPart(addr string) string {
	i := lastColon(addr)
	if i < 0 {
		return ""
	}
	return addr[i+1:]
}
