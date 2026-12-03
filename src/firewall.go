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
	// AdGuard 模块自己的 nat 链名。它的规则守护会周期性把它插到 OUTPUT 前部，
	// 链内末尾是「所有 53 → REDIRECT 55142」。谁在 OUTPUT 里排前面，谁就吃掉全部 DNS。
	adgChain = "ADGUARD"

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

	// 顺序不能动：53 劫持必须排在 uid0 豁免之前。
	//
	// 本机真正发起 DNS 查询的是系统自带的 dns_proxyd（OPPO 机型，以 root 跑）。
	// 若把 uid0 豁免提前，它就会绕过劫持、改走 IPv6 系统 DNS，被 v6 链的
	// 53 REJECT 秒拒且不会回退 v4，表现为 getaddrinfo 0 ms 直接失败、谷歌全 000。
	// gdirect 自己的转发走 DoH（443）与本地回环，不经过 53，因此不会自环。
	base := [][]string{
		{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", f.dnsPort},
		{"-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", f.dnsPort},
		{"-d", "127.0.0.0/8", "-j", "RETURN"},
		{"-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
	}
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
	f.hookAdGuard()
	f.upV6()
	return nil
}

// ───────── 与 AdGuard 争 DNS 归属的根治 ──
//
// AdGuard 的 rules.sh 每十几秒重排 nat OUTPUT，并在链尾写
//   -p udp --dport 53 -j REDIRECT --to-ports 55142
// 谁在 OUTPUT 里排在前面，谁就收走全部 53 查询。靠 watchdog 抢第 1 位只能
// 打成拉锯战：被挤到后面的那几秒里，谷歌域全部由 AdGuard 解析，
// 实测 30 次请求 30 次 000（DNS 立即失败，curl 耗时 0.001s）。
//
// 根治：不再抢 OUTPUT 位置，而是把两条 53 劫持插进 ADGUARD 链自身的第 1 条。
// 链内规则先于链尾的 55142 规则匹配，于是无论 ADGUARD 整体在 OUTPUT 第几位，
// 53 都会先落到我们这里；非谷歌域在 dns.go 里再转给 55142，AdGuard 功能不受影响。

func (f *firewall) hasAdgChain() bool {
	cmd := exec.Command(f.ipt, "-t", "nat", "-S", adgChain)
	cmd.Env = []string{iptEnv}
	return cmd.Run() == nil
}

// adgHooked ADGUARD 链里 UDP 与 TCP 两条 53 劫持是否都在。
// 不能只看首条：只剩一条时若判为完好，另一条就永远不会被补回，
// 该协议的 DNS 会一直由 AdGuard 处理（污染结果直接进解析器）。
func (f *firewall) adgHooked() bool {
	if !f.hasAdgChain() {
		return true // 没装 AdGuard，无需处理
	}
	out, err := exec.Command(f.ipt, "-t", "nat", "-S", adgChain).Output()
	if err != nil {
		return true
	}
	haveUDP, haveTCP := false, false
	for _, line := range strings.Split(string(out), "\n") {
		norm := strings.Join(strings.Fields(line), " ")
		if !strings.Contains(norm, "--dport 53") ||
			!strings.Contains(norm, "REDIRECT --to-ports "+f.dnsPort) {
			continue
		}
		if strings.Contains(norm, "-p udp") {
			haveUDP = true
		}
		if strings.Contains(norm, "-p tcp") {
			haveTCP = true
		}
	}
	return haveUDP && haveTCP
}

// hookAdGuard 把 53 劫持插到 ADGUARD 链首位（幂等）。
func (f *firewall) hookAdGuard() bool {
	if !f.hasAdgChain() {
		return false
	}
	if f.adgHooked() {
		return true
	}
	// 清掉自己可能残留的同类规则，避免反复插入堆成几十条。
	f.dropAdgHook()
	// 必须带 ! --uid-owner 0：AdGuardHome 以 root 跑，它自己向上游查 DNS 的包
	// 若也被劫持到 15353，就会形成「我→55142→我」的死循环，国内域名一起解析不了。
	f.quiet("-t", "nat", "-I", adgChain, "1", "-p", "udp", "--dport", "53",
		"-m", "owner", "!", "--uid-owner", "0", "-j", "REDIRECT", "--to-ports", f.dnsPort)
	f.quiet("-t", "nat", "-I", adgChain, "1", "-p", "tcp", "--dport", "53",
		"-m", "owner", "!", "--uid-owner", "0", "-j", "REDIRECT", "--to-ports", f.dnsPort)
	return f.adgHooked()
}

// dropAdgHook 撤掉插在 ADGUARD 链里的 53 劫持。
// 必须撤：模块被停用后若规则还留着，53 会继续被 REDIRECT 到无人监听的端口，
// 表现为「关了模块连国内站都解析不了」。
//
// 删除时必须把 -m udp / -m tcp 显式写全：iptables -D 要求规则描述逐项一致，
// 只写 -p udp 会报「No chain/target/match by that name」，规则静默留在链上。
func (f *firewall) dropAdgHook() {
	if !f.hasAdgChain() {
		return
	}
	for i := 0; i < 6; i++ {
		cmd := exec.Command(f.ipt, "-w", "3", "-t", "nat", "-D", adgChain,
			"-p", "udp", "-m", "udp", "--dport", "53", "-m", "owner", "!", "--uid-owner", "0",
			"-j", "REDIRECT", "--to-ports", f.dnsPort)
		cmd.Env = []string{iptEnv}
		if cmd.Run() != nil {
			break
		}
	}
	for i := 0; i < 6; i++ {
		cmd := exec.Command(f.ipt, "-w", "3", "-t", "nat", "-D", adgChain,
			"-p", "tcp", "-m", "tcp", "--dport", "53", "-m", "owner", "!", "--uid-owner", "0",
			"-j", "REDIRECT", "--to-ports", f.dnsPort)
		cmd.Env = []string{iptEnv}
		if cmd.Run() != nil {
			break
		}
	}
}

// down 移除全部规则，恢复原状。
func (f *firewall) down() {
	f.dropAdgHook()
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
	// 关键：系统 DNS 列表里常带 fe80::1（路由器链路本地 IPv6 地址）。
	// Android 内核没有 ip6 的 nat 表，v6 的 53 无法 REDIRECT，于是解析器优先
	// 打 v6 DNS，而这条链路到路由器不通 —— UDP 立刻回 icmp6-port-unreachable，
	// getaddrinfo 当场放弃，表现为 curl 耗时 0.001 秒、返回 000，
	// 而同一时刻用 --resolve 指定 IP 访问谷歌是 302 成功的。
	// 这里把 v6 的 53 直接拒掉，解析器立刻判定该服务器不可用并回退 v4，
	// v4 的 53 再被本模块接管。
	// 注意顺序：必须插在 uid 0 的 RETURN 之前，否则以 root 运行的 netd/dns_proxyd
	// 发出的 v6 查询会先被放行，拒绝规则永远匹配不到。
	f.quiet6("-I", v6Chain, "1", "-p", "udp", "--dport", "53",
		"-j", "REJECT", "--reject-with", "icmp6-port-unreachable")
	f.quiet6("-I", v6Chain, "2", "-p", "tcp", "--dport", "53",
		"-j", "REJECT", "--reject-with", "tcp-reset")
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

// jumpCount 返回 OUTPUT 里指向本链的跳转条数，以及第一条规则是否就是它。
// 只看「第一条是不是」不够：补回时若先 -D 再 -I，而链上残留了第二条，
// 就会永远维持两条，包在 OUTPUT 与链之间来回匹配两次。
func (f *firewall) jumpCount() (int, bool) {
	out, err := exec.Command(f.ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return -1, false
	}
	n := 0
	first, seen := false, false
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A OUTPUT") {
			continue
		}
		isJump := strings.Join(strings.Fields(line), " ") == "-A OUTPUT -j "+natChain
		if !seen {
			first, seen = isJump, true
		}
		if isJump {
			n++
		}
	}
	return n, seen && first
}

// ensureJump 保证 OUTPUT 里恰好一条跳转且位于首位（幂等）。
// 必须先把重复的全部删干净再插，否则 -D 一条 -I 一条只会原地循环。
func (f *firewall) ensureJump() {
	removed := 0
	for i := 0; i < 12; i++ {
		if err := f.run("-t", "nat", "-D", "OUTPUT", "-j", natChain); err != nil {
			break
		}
		removed++
	}
	for i := 0; i < 3; i++ {
		if err := f.run("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain); err == nil {
			return
		}
		time.Sleep(120 * time.Millisecond)
	}
}

// isFirstJump OUTPUT 第一条规则是否就是指向本链的跳转。
// 其它模块（ciadpi / AdGuard）的守护会往第 1 位重插自己的规则，
// 把本模块挤到后面，导致 uid 0 的 RETURN 抢先命中、目标流量漏掉。
func (f *firewall) isFirstJump() bool {
	_, first := f.jumpCount()
	return first
}

// watchdog 每 5 秒自检：钩子丢了就重建、被挤位就置顶、
// route_localnet 被重置就重新打开。
func (f *firewall) watchdog(stop <-chan struct{}, logf func(string, ...any)) {
	// 500 毫秒：ADGUARD 链若被 AdGuard 的守护整条重建，我们的 53 钩子会一起消失，
	// 这期间谷歌域由 AdGuard 解析。收紧到 0.5 秒可把这段空窗压到几乎无法感知。
	// 完整自检（端口、链残缺、route_localnet、OUTPUT 置顶）成本高，每 4 拍做一次。
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	beat := 0
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			beat++
			if f.hasAdgChain() && !f.adgHooked() {
				if f.hookAdGuard() {
					logf("AdGuard 链重建，DNS 钩子已补回")
				} else {
					logf("AdGuard 链重建，DNS 钩子补回失败")
				}
			}
			// 每拍只保证「恰好一条跳转」。不比较首位：ciadpi 的守护会持续把
			// 自己（uid0 专用规则）插到第 1 位，若这里也每拍抢位就会永久拉锯，
			// 每 500ms 删插一次反而制造规则抖动。位置纠正交给 2 秒周期的自检。
			if n, _ := f.jumpCount(); n != 1 {
				logf("跳转条数异常(=%d)，立即重建", n)
				f.ensureJump()
			}
			if beat%4 != 0 {
				continue
			}
			if !f.healthy() {
				// 分层自愈：只是跳转被别的模块挤掉时补一条即可，
				// 全量重建会清空链造成秒级断流，只有当链本身残缺时才做。
				if f.chainIntact() {
					logf("接管钩子丢失，补回跳转")
					f.ensureJump()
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
			if n, first := f.jumpCount(); n != 1 || !first {
				logf("跳转被其它模块挤到非首位(条数=%d)，重新置顶", n)
				f.ensureJump()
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
