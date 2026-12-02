// firewall.go 用 iptables 做精确接管，不建 TUN、不改路由表。
//
// 只做四件事：
//  1. 把 53 劫持到本地 DNS（必须排在 uid 0 豁免之前，否则系统解析器会绕过我们）
//  2. 把谷歌段的 80/443 REDIRECT 到本地接管口
//  3. 拦掉谷歌段的 UDP 443，逼应用走 TCP，否则分片没有机会生效
//  4. 对谷歌 IPv6 前缀快速拒绝，把应用赶回 IPv4
//
// 其余流量规则根本不匹配，等于完全没被动过。
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	natChain  = "GSNI_NAT"
	quicChain = "GSNI_QUIC"
	// IPv6 走 filter 表：很多 Android 内核没编译 ip6 的 nat 表
	// （报 Table does not exist），所以 v6 不能 REDIRECT，只能快速拒绝。
	v6Chain = "GSNI6_V6"

	routeLocalnet = "/proc/sys/net/ipv4/conf/all/route_localnet"
	iptEnv        = "PATH=/system/bin:/system/xbin:/sbin:/usr/bin:/bin"
)

type firewall struct {
	ipt     string
	ipt6    string
	dnsPort string
	tlsPort string
	httpOn  bool
	quicOn  bool
	local   string

	mu      sync.Mutex
	tracked map[string]bool
	order   []string
	max     int
	nets    []*net.IPNet
}

func newFirewall(cfg *settings) *firewall {
	return &firewall{
		ipt:     findBin("iptables", "/system/bin/iptables", "/system/xbin/iptables", "/sbin/iptables"),
		ipt6:    findBin("ip6tables", "/system/bin/ip6tables", "/system/xbin/ip6tables", "/sbin/ip6tables"),
		dnsPort: portPart(cfg.DNSListen),
		tlsPort: portPart(cfg.TLSListen),
		httpOn:  cfg.HTTPRedirect,
		quicOn:  cfg.QUICBlock,
		tracked: map[string]bool{},
		max:     cfg.MaxTrackedIP,
		nets:    parseNets(googleV4),
	}
}

func findBin(name string, cands ...string) string {
	if _, err := exec.LookPath(name); err == nil {
		return name
	}
	for _, p := range cands {
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
	}
	return name
}

func parseNets(list []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		if _, nw, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			out = append(out, nw)
		}
	}
	return out
}

// ─────────────────────────── 执行 ──

func (f *firewall) exec(bin string, args ...string) error {
	// -w 3：与本机其它模块（AdGuard 的规则守护）争用 xtables 锁时等待而不是直接失败。
	// 缺了它会出现「规则看似加了其实没加」的静默失败。
	args = append([]string{"-w", "3"}, args...)
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{iptEnv}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v (%s)", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (f *firewall) run(args ...string) error  { return f.exec(f.ipt, args...) }
func (f *firewall) quiet(args ...string)      { _ = f.run(args...) }
func (f *firewall) run6(args ...string) error { return f.exec(f.ipt6, args...) }
func (f *firewall) quiet6(args ...string)     { _ = f.run6(args...) }

// ─────────────────────────── 建立 ──

// up 安装全部规则，幂等。
func (f *firewall) up() error {
	// REDIRECT 落地在 127.0.0.1，route_localnet=0 时内核直接丢包，
	// 表现为端口在听却永远没有 accept。系统重置后会回落 0，必须由模块保证。
	f.setRouteLocalnet(true)

	f.quiet("-t", "nat", "-N", natChain)
	f.quiet("-t", "nat", "-F", natChain)
	// 链刚被清空，内存登记表必须同步重置。
	// 否则重建时 trackCIDR 会把所有静态段当成"已登记"直接跳过，
	// 链上只剩 4 条基础规则 —— 表现为模块在跑、端口在听、但谷歌全部超时。
	f.mu.Lock()
	f.tracked = map[string]bool{}
	f.order = nil
	f.mu.Unlock()
	// 先清掉 OUTPUT 里可能残留的重复跳转，免得包在链里走两遍。
	for i := 0; i < 8 && f.hasJump(); i++ {
		f.quiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
	}
	if err := f.run("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain); err != nil {
		return err
	}

	// 只劫持 53。绝不能劫持本地 DNS 的监听端口（如 AdGuard 的 55142）：
	// 我们自己正是把非谷歌查询转发给它，劫持它会让「我→它→我」形成死循环，
	// 表现为百度等非谷歌域名解析超时。
	base := [][]string{
		{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", f.dnsPort},
		{"-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", f.dnsPort},
	}
	base = append(base,
		[]string{"-d", "127.0.0.0/8", "-j", "RETURN"},
		// 守护进程以 root 跑，这里放行它自己的出口（DoH/隧道）。
		// 53 与 55142 的劫持都排在本条之前，netd 与 dns_proxyd 的查询仍会被接管；
		// 不能用 SO_MARK：Android 用 fwmark 做选路，自定 mark 会把出口包送进无路由表。
		[]string{"-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
	)
	for _, r := range base {
		f.quiet(append([]string{"-t", "nat", "-A", natChain}, r...)...)
	}

	f.quiet("-N", quicChain)
	f.quiet("-F", quicChain)
	f.quiet("-D", "OUTPUT", "-j", quicChain)
	f.quiet("-I", "OUTPUT", "1", "-j", quicChain)

	for _, c := range googleV4 {
		f.trackCIDR(c)
	}
	f.upV6()
	return nil
}

// down 移除全部规则，恢复原状。
func (f *firewall) down() {
	f.downV6()
	f.setRouteLocalnet(false)
	f.quiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
	f.quiet("-D", "OUTPUT", "-j", quicChain)
	f.quiet("-t", "nat", "-F", natChain)
	f.quiet("-t", "nat", "-X", natChain)
	f.quiet("-F", quicChain)
	f.quiet("-X", quicChain)
}

// upV6 对谷歌 IPv6 前缀直接拒绝：
//   - TCP 80/443 用 tcp-reset，实测把 10 秒黑洞压到毫秒级，应用立刻回退 IPv4
//   - UDP 443 用 icmp6-port-unreachable，让应用马上放弃 QUIC
//
// 手机有公网 IPv6 时会先试 IPv6，而本网络到谷歌 IPv6 是纯黑洞。
func (f *firewall) upV6() {
	if f.ipt6 == "" {
		return
	}
	f.quiet6("-N", v6Chain)
	f.quiet6("-F", v6Chain)
	for i := 0; i < 8 && f.hasJump6(); i++ {
		f.quiet6("-D", "OUTPUT", "-j", v6Chain)
	}
	if err := f.run6("-I", "OUTPUT", "1", "-j", v6Chain); err != nil {
		return
	}
	f.quiet6("-A", v6Chain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN")
	f.quiet6("-A", v6Chain, "-d", "::1/128", "-j", "RETURN")
	for _, c := range googleV6 {
		f.quiet6("-A", v6Chain, "-d", c, "-p", "tcp", "--dport", "443", "-j", "REJECT", "--reject-with", "tcp-reset")
		f.quiet6("-A", v6Chain, "-d", c, "-p", "tcp", "--dport", "80", "-j", "REJECT", "--reject-with", "tcp-reset")
		if f.quicOn {
			f.quiet6("-A", v6Chain, "-d", c, "-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable")
		}
	}
}

func (f *firewall) downV6() {
	if f.ipt6 == "" {
		return
	}
	for i := 0; i < 8 && f.hasJump6(); i++ {
		f.quiet6("-D", "OUTPUT", "-j", v6Chain)
	}
	f.quiet6("-F", v6Chain)
	f.quiet6("-X", v6Chain)
}

// ─────────────────────────── 精确接管 ──

// covered 若地址已被静态段覆盖，就不必再插一条 /32。
func (f *firewall) covered(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, nw := range f.nets {
		if nw.Contains(ip) {
			return true
		}
	}
	return false
}

// trackCIDR 纳入接管；超出容量上限时淘汰最旧的一条。
func (f *firewall) trackCIDR(cidr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	cidr = strings.TrimSpace(cidr)
	if cidr == "" || f.tracked[cidr] || f.covered(cidr) {
		return false
	}
	for len(f.order) >= f.max {
		old := f.order[0]
		f.order = f.order[1:]
		delete(f.tracked, old)
		f.dropLocked(old)
	}
	f.tracked[cidr] = true
	f.order = append(f.order, cidr)
	f.addLocked(cidr)
	return true
}

func (f *firewall) addLocked(cidr string) {
	f.quiet("-t", "nat", "-A", natChain, "-d", cidr, "-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", f.tlsPort)
	if f.httpOn {
		f.quiet("-t", "nat", "-A", natChain, "-d", cidr, "-p", "tcp", "--dport", "80",
			"-j", "REDIRECT", "--to-ports", f.tlsPort)
	}
	if f.quicOn {
		f.quiet("-A", quicChain, "-d", cidr, "-p", "udp", "--dport", "443",
			"-j", "REJECT", "--reject-with", "icmp-port-unreachable")
	}
}

func (f *firewall) dropLocked(cidr string) {
	f.quiet("-t", "nat", "-D", natChain, "-d", cidr, "-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", f.tlsPort)
	if f.httpOn {
		f.quiet("-t", "nat", "-D", natChain, "-d", cidr, "-p", "tcp", "--dport", "80",
			"-j", "REDIRECT", "--to-ports", f.tlsPort)
	}
	if f.quicOn {
		f.quiet("-D", quicChain, "-d", cidr, "-p", "udp", "--dport", "443",
			"-j", "REJECT", "--reject-with", "icmp-port-unreachable")
	}
}

// trackIP 把 DNS 下发过的地址纳入精确接管。
func (f *firewall) trackIP(ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" || strings.Contains(ip, ":") {
		return // 只接管 IPv4，AAAA 一律不下发
	}
	f.trackCIDR(ip)
}

func (f *firewall) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tracked)
}

// ─────────────────────────── 自检 ──

func (f *firewall) healthy() bool {
	cmd := exec.Command(f.ipt, "-t", "nat", "-C", "OUTPUT", "-j", natChain)
	cmd.Env = []string{iptEnv}
	return cmd.Run() == nil
}

func (f *firewall) hasJump() bool {
	out, err := exec.Command(f.ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "-j "+natChain)
}

// chainIntact 链内规则条数是否达到全量。
// 用来区分「跳转被挤掉」与「整条链被清空」两种故障，避免无谓的全量重建。
func (f *firewall) chainIntact() bool {
	out, err := exec.Command(f.ipt, "-t", "nat", "-S", natChain).Output()
	if err != nil {
		return false
	}
	want := 4 + len(googleV4)
	if f.httpOn {
		want = 4 + 2*len(googleV4)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.HasPrefix(line, "-A "+natChain) {
			n++
		}
	}
	return n >= want
}

func (f *firewall) hasJump6() bool {
	if f.ipt6 == "" {
		return false
	}
	cmd := exec.Command(f.ipt6, "-C", "OUTPUT", "-j", v6Chain)
	cmd.Env = []string{iptEnv}
	return cmd.Run() == nil
}

// isFirstJump OUTPUT 第一条规则是否就是指向本链的跳转。
// 其它模块（ciadpi / AdGuard）的守护会往第 1 位重插自己的规则，
// 把本模块挤到后面，导致 uid 0 的 RETURN 抢先命中、目标流量漏掉。
func (f *firewall) isFirstJump() bool {
	out, err := exec.Command(f.ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A OUTPUT") {
			continue
		}
		return strings.Join(strings.Fields(line), " ") == "-A OUTPUT -j "+natChain
	}
	return false
}

// watchdog 每 5 秒自检：钩子丢了就重建、被挤位就置顶、
// route_localnet 被重置就重新打开。
func (f *firewall) watchdog(stop <-chan struct{}, logf func(string, ...any)) {
	// 2 秒：外面 AdGuard 的规则守护每十几秒会重排 OUTPUT，跳转被挤掉的空窗
	// 只影响新建连接，收紧到 2 秒可把抖动压到基本感知不到。
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if !f.healthy() {
				// 分层自愈：只是跳转被别的模块挤掉时补一条即可，
				// 全量重建会清空链造成秒级断流，只有当链本身残缺时才做。
				if f.chainIntact() {
					logf("接管钩子丢失，补回跳转")
					f.quiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
					if err := f.run("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain); err != nil {
						logf("补跳转失败: %v", err)
					}
				} else {
					logf("规则链残缺，全量重建")
					if err := f.up(); err != nil {
						logf("重建失败: %v", err)
					}
				}
				continue
			}
			if !f.routeLocalnetOK() {
				logf("route_localnet 被重置为 0，重新打开")
				f.setRouteLocalnet(true)
			}
			if !f.isFirstJump() {
				logf("跳转被其它模块挤到非首位，重新置顶")
				f.quiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
				f.quiet("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain)
			}
		}
	}
}

func (f *firewall) setRouteLocalnet(on bool) bool {
	v := []byte("0\n")
	if on {
		v = []byte("1\n")
	}
	if err := os.WriteFile(routeLocalnet, v, 0o644); err != nil {
		return false
	}
	return f.routeLocalnetOK() == on
}

func (f *firewall) routeLocalnetOK() bool {
	b, err := os.ReadFile(routeLocalnet)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}
