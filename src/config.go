// Package main: gsnishaper 守护进程配置层。
// 所有可调参数都落盘在 config.json，WebUI 修改后 reload 生效，代码内不写死。
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// DoHNode 一个加密 DNS 上游。IP 固定用于直连，SNI 用于证书校验。
type DoHNode struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	IP   string `json:"ip"`
	SNI  string `json:"sni"`
}

// FragConfig 与 snishaper-core 的 tlsfrag 参数一一对应。
type FragConfig struct {
	Records      int  `json:"records"`
	Segments     int  `json:"segments"`
	IntervalMs   int  `json:"interval_ms"`
	ModMinorVer  bool `json:"mod_minor_ver"`
	OOB          bool `json:"oob"`
	OOBEx        bool `json:"oob_ex"`
	HeaderSplit  bool `json:"header_split"`
	AltRecordVer bool `json:"alt_record_ver"`
}

// Config 模块总配置。
type Config struct {
	Version      string      `json:"version"`
	DNSListen    string      `json:"dns_listen"`
	TLSListen    string      `json:"tls_listen"`
	ControlPath  string      `json:"control_path"`
	StatusPath   string      `json:"status_path"`
	LogPath      string      `json:"log_path"`
	LogMaxKB     int         `json:"log_max_kb"`
	LogKeep      int         `json:"log_keep"`
	UpstreamDNS  []string    `json:"upstream_dns"`
	DoH          []DoHNode   `json:"doh"`
	GoogleDomain []string    `json:"google_domains"`
	GoogleCIDR   []string    `json:"google_cidrs"`
	IPSeeds      []string    `json:"ip_seeds"`
	Fragment     FragConfig  `json:"fragment"`
	Upstream     UpstreamCfg `json:"upstream"`
	FragAfterUp  bool        `json:"frag_after_upstream"`
	QUICBlock    bool        `json:"quic_block"`
	HTTPRedirect bool        `json:"http_redirect"`
	MaxTrackedIP int         `json:"max_tracked_ip"`
	TLSProbeAddr string      `json:"-"`
}

const configPath = "/data/adb/gsnishaper/config.json"

// cfgFile 允许用环境变量指定配置路径（本地自检用），Android 上始终用默认路径。
func cfgFile() string {
	if v := os.Getenv("GSNISHAPER_CONFIG"); v != "" {
		return v
	}
	return configPath
}

// defaultConfig 返回出厂配置：只做 Google，其余直连。
func defaultConfig() *Config {
	return &Config{
		Version:     "0.5.21",
		DNSListen:   "127.0.0.1:15353",
		TLSListen:   "127.0.0.1:18081",
		ControlPath: "/data/adb/gsnishaper/run/control.sock",
		StatusPath:  "/data/adb/gsnishaper/run/status.json",
		LogPath:     "/data/adb/gsnishaper/log/gsnishaper.log",
		LogMaxKB:    512,
		LogKeep:     2,
		UpstreamDNS: []string{"223.5.5.5:53", "119.29.29.29:53"},
		DoH: []DoHNode{
			{Name: "alidns", URL: "https://dns.alidns.com/dns-query", IP: "223.5.5.5", SNI: "dns.alidns.com"},
			{Name: "dnspod", URL: "https://doh.pub/dns-query", IP: "1.12.12.12", SNI: "doh.pub"},
			{Name: "cloudflare-cdn", URL: "https://cloudflare-dns.com/dns-query", IP: "104.16.248.249", SNI: "cloudflare-dns.com"},
			{Name: "cloudflare-cdn2", URL: "https://cloudflare-dns.com/dns-query", IP: "104.16.249.249", SNI: "cloudflare-dns.com"},
			{Name: "google", URL: "https://dns.google/dns-query", IP: "8.8.8.8", SNI: "dns.google"},
		},
		IPSeeds: []string{
			"173.194.5.179", "142.251.142.66", "74.125.131.180", "192.178.232.134", "172.217.129.168", "142.250.154.195", "172.253.123.128", "192.178.166.207", "172.253.150.128", "142.251.119.114", "172.253.158.188", "172.217.161.76", "74.125.194.129",
		},
		GoogleDomain: []string{
			"google.com", "google.com.hk", "google.cn", "gstatic.com", "googleapis.com",
			"googleusercontent.com", "googlevideo.com", "ytimg.com", "youtube.com",
			"youtu.be", "yt.be", "youtube-nocookie.com", "youtubekids.com",
			"youtubeeducation.com", "youtubemobilesupport.com", "youtubeembeddedplayer.googleapis.com",
			"ggpht.com", "gvt1.com", "gvt2.com", "gvt3.com", "googlesource.com",
			"chromium.org", "chrome.com", "android.com", "withgoogle.com",
			"recaptcha.net", "goo.gl", "g.co", "gmail.com", "blogger.com", "blogspot.com",
			"googleblog.com", "google.dev", "googletagmanager.com", "googletagservices.com",
		},
		GoogleCIDR: []string{
			"8.8.4.0/24", "8.8.8.0/24",
			"64.233.160.0/19", "66.102.0.0/20", "66.249.80.0/20", "72.14.192.0/18",
			"74.125.0.0/16", "108.177.0.0/17", "142.250.0.0/15", "142.251.0.0/16",
			"172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "192.178.0.0/15",
			"207.126.144.0/20", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
		},
		Fragment: FragConfig{
			Records: 4, Segments: 1, IntervalMs: 50,
			ModMinorVer: true, OOB: false, OOBEx: false,
			HeaderSplit: false, AltRecordVer: false,
		},
		Upstream:     UpstreamCfg{Enabled: false, Type: "socks5", Addr: "127.0.0.1:7890", Timeout: 8000},
		FragAfterUp:  false,
		QUICBlock:    true,
		HTTPRedirect: true,
		MaxTrackedIP: 384,
	}
}

var (
	cfgMu   sync.RWMutex
	curCfg  = defaultConfig()
	cfgPath = configPath
)

// loadConfig 读盘；文件缺失或损坏时写出出厂配置，保证自愈。
func loadConfig(path string) (*Config, error) {
	cfgPath = path
	cfg := defaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if e := saveConfig(path, cfg); e != nil {
				return nil, e
			}
			return cfg, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("config.json 解析失败: %w", err)
	}
	cfg.normalize()
	if err := saveConfig(path, cfg); err != nil {
		return nil, err
	}
	cfgMu.Lock()
	curCfg = cfg
	cfgMu.Unlock()
	return cfg, nil
}

func saveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// normalize 兜底非法值，任何一项坏了都不至于让守护进程起不来。
func (c *Config) normalize() {
	d := defaultConfig()
	if c.DNSListen == "" {
		c.DNSListen = d.DNSListen
	}
	if c.TLSListen == "" {
		c.TLSListen = d.TLSListen
	}
	// 强制回环：iptables REDIRECT 把本机流量送到 127.0.0.1，绑 0.0.0.0 只会
	// 额外把 15353/18081 暴露给整个局域网（曾被观察到外部地址连进 18081）。
	// 旧配置里固化的 0.0.0.0 也在这里被就地纠正，不依赖用户手动改。
	c.DNSListen = loopbackOnly(c.DNSListen, "15353")
	c.TLSListen = loopbackOnly(c.TLSListen, "18081")
	if c.ControlPath == "" {
		c.ControlPath = d.ControlPath
	}
	if c.StatusPath == "" {
		c.StatusPath = d.StatusPath
	}
	if c.LogPath == "" {
		c.LogPath = d.LogPath
	}
	if c.LogMaxKB <= 0 {
		c.LogMaxKB = d.LogMaxKB
	}
	if c.LogKeep <= 0 {
		c.LogKeep = d.LogKeep
	}
	if len(c.UpstreamDNS) == 0 {
		c.UpstreamDNS = d.UpstreamDNS
	}
	if len(c.DoH) == 0 {
		c.DoH = d.DoH
	}
	// 内置域名/网段必须始终生效：旧配置里固化的老列表不能把后来新增的
	// YouTube 等域名挡在外面（曾导致 youtu.be 直接 NXDOMAIN 0.003s 失败）。
	c.GoogleDomain = mergeUnique(d.GoogleDomain, c.GoogleDomain)
	if len(c.GoogleCIDR) == 0 {
		c.GoogleCIDR = d.GoogleCIDR
	}
	if c.Fragment.Records <= 0 {
		c.Fragment.Records = d.Fragment.Records
	}
	if c.Fragment.Segments <= 0 {
		c.Fragment.Segments = d.Fragment.Segments
	}
	if c.Fragment.IntervalMs < 0 {
		c.Fragment.IntervalMs = d.Fragment.IntervalMs
	}
	if len(c.IPSeeds) == 0 {
		c.IPSeeds = d.IPSeeds
	}
	if c.MaxTrackedIP <= 0 {
		c.MaxTrackedIP = d.MaxTrackedIP
	}
	for i := range c.GoogleDomain {
		c.GoogleDomain[i] = strings.ToLower(strings.TrimSpace(c.GoogleDomain[i]))
	}
}

func currentConfig() *Config {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	cp := *curCfg
	return &cp
}

// mergeUnique 按顺序合并去重，base 在前保证内置项优先保留。
func mergeUnique(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, v := range list {
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// loopbackOnly 把监听地址强制收敛到 127.0.0.1，端口保留。
func loopbackOnly(addr, defPort string) string {
	if addr == "" {
		return "127.0.0.1:" + defPort
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "127.0.0.1:" + defPort
	}
	return "127.0.0.1:" + port
}
