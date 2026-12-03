// knowledge.go 收藏「这个模块对世界知道什么」：谷歌系域名表、谷歌网段、
// 谷歌 IPv6 前缀、锚点地址，以及基于它们的判定函数。
//
// 这一层刻意与配置层分开。域名和网段属于代码事实，不落盘、不可被旧配置覆盖；
// 配置层只保留端口、日志、DoH、分片这类真正需要按环境调整的参数。
// 旧版把域名表也写进 config.json，结果历史配置把新域名挡在外面，V 站直连不了，
// 这是本次重构要彻底消灭的一类问题。
package main

import (
	"net"
	"strings"
)

// ─────────────────────────── 域名表 ──

// googleSuffix 精确后缀域名。匹配规则是后缀式：等于它、或以 "."+它 结尾。
var googleSuffix = []string{
	// google.com 主组
	"google.com", "google.com.hk", "googleapis.com", "googleusercontent.com",
	"lh3.googleusercontent.com", "antigravity.google", "blogger.com", "blogspot.com",
	"blogblog.com", "research.google", "googleearth.com", "g.co", "get.app",
	"webrtc.org", "tensorflow.org", "androidtv.com", "doc.new", "sheet.new",
	"slide.new", "form.new", "site.new", "keep.new", "cal.new", "website.new",
	"schema.org", "googleapps.com", "goo.gl", "chrome.com", "chromebook.com",
	"withgoogle.com", "gmail.com", "gstatic.com", "google.cn", "google.at",
	// clients6：谷歌账号与 Gemini 的前端都会打到这里
	"signaler-pa.clients6.google.com", "clients6.google.com",
	// Gemini / DeepMind / Antigravity / kstatic / Waze / Blog
	"gemini.google.com", "gemini.google", "deepmind.google",
	"cloudcode-pa.googleapis.com", "kstatic.googleusercontent.com", "waze.com",
	"blog.google",
	// Android
	"android.com", "androidify.com",
	// 其余在用的谷歌二级域（源码以 *.google.com 通配覆盖）
	"googletagmanager.com", "googletagservices.com", "recaptcha.net",
	"gvt1.com", "gvt2.com", "gvt3.com", "doubleclick.net", "googlesource.com",
	"chromium.org", "googleblog.com", "googledomains.com", "google.dev",
	"firebaseio.com", "firebaseapp.com", "appspot.com", "google.co.jp",
	"google.co.uk", "google.de", "google.fr", "google.com.tw",
	"play.googleapis.com", "ssl.gstatic.com", "fonts.gstatic.com", "www.gstatic.com",
}

// googleBase 用于 google.* 跨 TLD 通配：域名里出现这些段且末段是常见 TLD 即算谷歌系。
var googleBase = []string{"google", "googleapis", "gstatic"}

// googleTLD 允许作为 google.* 末段的地区/国家 TLD。
var googleTLD = map[string]bool{
	"com": true, "cn": true, "hk": true, "tw": true, "jp": true, "kr": true,
	"uk": true, "de": true, "fr": true, "it": true, "es": true, "nl": true,
	"ru": true, "ca": true, "au": true, "in": true, "br": true, "mx": true,
	"sg": true, "my": true, "th": true, "vn": true, "id": true, "ph": true,
	"be": true, "ch": true, "se": true, "no": true, "dk": true, "fi": true,
	"pl": true, "pt": true, "gr": true, "ie": true, "at": true, "nz": true,
	"google": true,
}

// ─────────────────────────── 网段表 ──

// googleV4 谷歌 IPv4 段。既用于 iptables 精确接管，也用于 DoH 结果合法性判定。
var googleV4 = []string{
	"8.8.4.0/24", "8.8.8.0/24",
	"64.233.160.0/19", "66.102.0.0/20", "66.249.80.0/20", "72.14.192.0/18",
	"74.125.0.0/16", "108.177.0.0/17", "142.250.0.0/15", "142.251.0.0/16",
	"172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16", "192.178.0.0/15",
	"207.126.144.0/20", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
	"35.190.0.0/17", "35.191.0.0/16", "130.211.0.0/22", "35.241.0.0/16",
	"34.96.0.0/12", "34.64.0.0/10",
}

// googleV6 谷歌 IPv6 前缀。本网络到这些前缀是纯黑洞，必须快速拒绝把应用赶回 IPv4，
// 否则应用会先试 IPv6 白等十几秒。
var googleV6 = []string{
	"2607:f8b0::/32", "2a00:1450::/32", "2404:6800::/32",
	"2001:4860::/32", "2600:1900::/28",
}

// googleAnchor 内置锚点：DoH 结果为空或被投毒时，用这批地址兜底。
// 只能在「没有任何有效候选」时使用，因为本线路可用地址会随时间漂移。
var googleAnchor = []string{
	// 早期实测可达的老锚点（142.251.142.193 / 142.250.154.195 已证死，移除）
	"142.251.142.66", "142.251.119.114",
	"64.233.189.132", "74.125.131.180",
	"172.253.158.188", "172.217.161.76", "74.125.194.129",
	// 2026-12-02 按 19 个网页网段取样、手机出口实测可用的地址（8~10 分钟内有效）
	"66.102.2.1", "72.14.200.1", "72.14.232.1",
	"74.125.32.1", "74.125.96.1", "74.125.160.1", "74.125.224.1",
	"108.177.16.1", "108.177.48.1", "108.177.80.1", "108.177.112.1",
	"142.250.64.1", "142.250.192.1",
	"172.217.32.1", "172.217.96.1", "172.217.224.1",
	"172.253.32.1", "172.253.96.1", "172.253.160.1", "172.253.224.1",
	"173.194.32.1", "173.194.96.1", "173.194.224.1",
	"216.58.196.1",
}

// ─────────────────────────── 判定 ──

func normalizeName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// suffixMatch name 等于 suffix，或以 "."+suffix 结尾。这样 a.google.com 命中
// google.com，而 notgoogle.com 不会误判。
func suffixMatch(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// isGoogle 判断域名是否属于接管范围。
func isGoogle(name string) bool {
	n := normalizeName(name)
	if n == "" {
		return false
	}
	for _, s := range googleSuffix {
		if suffixMatch(n, s) {
			return true
		}
	}
	parts := strings.Split(n, ".")
	if len(parts) < 2 {
		return false
	}
	if !googleTLD[parts[len(parts)-1]] {
		return false
	}
	head := parts[:len(parts)-1]
	for _, base := range googleBase {
		if base == parts[len(parts)-1] {
			return true
		}
		for _, seg := range head {
			if seg == base {
				return true
			}
		}
	}
	return false
}

// netSet 预解析网段集合。
type netSet struct {
	nets []*net.IPNet
}

func newNetSet(list []string) *netSet {
	s := &netSet{}
	for _, c := range list {
		if _, nw, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			s.nets = append(s.nets, nw)
		}
	}
	return s
}

func (s *netSet) has(ip string) bool {
	v := net.ParseIP(strings.TrimSpace(ip))
	if v == nil {
		return false
	}
	for _, nw := range s.nets {
		if nw.Contains(v) {
			return true
		}
	}
	return false
}

var googleNets = newNetSet(googleV4)

// inGoogleRange 判定一个 IP 是否落在谷歌段内。
// 这是防投毒的关键一环：国内 DoH 对谷歌域经常返回一个完全无关的地址，
// 落不进谷歌段就直接丢弃，绝不下发给应用。
func inGoogleRange(ip string) bool { return googleNets.has(ip) }
