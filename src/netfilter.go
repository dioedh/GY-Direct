// netfilter.go: 只用 iptables 做「精确接管」，不建 TUN、不改路由表。
// 只把 Google 目的 IP 的 443/80 重定向到本地，DNS 查询劫持到本地；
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
	// fwMark 给守护进程自身的出站 socket 打标，避免自己的 DoH/上游 DNS 被再次劫持形成回环。
	fwMark = 0x2025
)

type nf struct {
	ipt      string
	dnsPort  string
	tlsPort  string
	httpOn   bool
	quicOn   bool
	localDNS string

	mu      sync.Mutex
	tracked map[string]bool
	order   []string
	max     int
	nets    []*net.IPNet // 已由 CIDR 段覆盖的谷歌网段
}

func newNF(cfg *Config) *nf {
	bin := "iptables"
	if _, err := exec.LookPath(bin); err != nil {
		for _, p := range []string{"/system/bin/iptables", "/system/xbin/iptables", "/sbin/iptables"} {
			if _, err := exec.LookPath(p); err == nil {
				bin = p
				break
			}
		}
	}
	_, dnsPort := splitHostPort(cfg.DNSListen)
	_, tlsPort := splitHostPort(cfg.TLSListen)
	return &nf{
		ipt:     bin,
		dnsPort: dnsPort,
		tlsPort: tlsPort,
		httpOn:  cfg.HTTPRedirect,
		quicOn:  cfg.QUICBlock,
		tracked: make(map[string]bool),
		max:     cfg.MaxTrackedIP,
		nets:    parseCIDRs(cfg.GoogleCIDR),
	}
}

func splitHostPort(addr string) (string, string) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, ""
	}
	return addr[:i], addr[i+1:]
}

func (n *nf) run(args ...string) error {
	cmd := exec.Command(n.ipt, args...)
	cmd.Env = []string{"PATH=/system/bin:/system/xbin:/sbin:/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (n *nf) runQuiet(args ...string) {
	_ = n.run(args...)
}

// Up 建立链与钩子。可重复执行（幂等）。
func (n *nf) Up() error {
	// 443/80 的 REDIRECT 落地地址是 127.0.0.1；route_localnet=0 时内核会把这类包
	// 直接丢掉，表现为端口在听却永远没有 accept（tls_conns=0、curl 超时）。
	// 以前靠手工 sysctl，系统重置后自动回落 0，必须由模块自己保证。
	if !n.setRouteLocalnet(true) {
		// 失败不致命：部分内核只读，继续装规则并让日志暴露问题
	}
	// nat 链
	n.runQuiet("-t", "nat", "-N", natChain)
	n.runQuiet("-t", "nat", "-F", natChain)
	n.runQuiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
	// 先清掉 OUTPUT 里可能残留的重复跳转（重建/watchdog 反复插入会让包走两遍链）。
	for i := 0; i < 8; i++ {
		if !n.hasJump() {
			break
		}
		n.runQuiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
	}
	if err := n.run("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain); err != nil {
		return err
	}
	// 自身豁免必须按 uid 认：Android 的临时端口范围与固定放行段重叠，
	// 用 --sport 61000:61999 会把浏览器自己的 443 也当成「自身流量」放走。
	// 守护进程以 root 运行，这里按 uid 0 全量豁免，既防回环又不误伤 App。
	// 顺序很关键：DNS 劫持必须排在 uid 豁免之前。
	// netd 以 root 运行，若先做 uid 0 豁免，系统解析器的 53 会被整体放行，
	// 谷歌域名就回到运营商/网关的污染结果（真机上表现为 0.003s 秒失败）。
	// 守护进程自己全部走 DoH（443），不碰 53，因此提前劫持不会回环。
	base := [][]string{
		// 本模块自身回交 AdGuard 的查询（固定源端口 53535）必须最先放行，
		// 否则会被下面的 53/55142 劫持抓回自己，形成自环。
		[]string{"-d", "127.0.0.1", "-p", "udp", "--sport", "53535", "-j", "RETURN"},
		[]string{"-d", "127.0.0.1", "-p", "tcp", "--sport", "53535", "-j", "RETURN"},
	}
	// 不管系统 DNS 指向哪里（网关 / 运营商 / AdGuard），53 这一跳统一接管：
	// netd 发往任意地址的 53 都落到本地 15353，非谷歌再走 DoH 转发回去。
	if n.localDNS != "" {
		if _, pt, err := net.SplitHostPort(n.localDNS); err == nil && pt != "" && pt != "53" {
			base = append(base,
				[]string{"-d", "127.0.0.1", "-p", "udp", "--dport", pt, "-j", "REDIRECT", "--to-ports", n.dnsPort},
				[]string{"-d", "127.0.0.1", "-p", "tcp", "--dport", pt, "-j", "REDIRECT", "--to-ports", n.dnsPort},
			)
		}
	}
	base = append(base,
		[]string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", n.dnsPort},
		[]string{"-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", n.dnsPort},
		[]string{"-d", "127.0.0.0/8", "-j", "RETURN"},
		[]string{"-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
	)

	for _, r := range base {
		n.runQuiet(append([]string{"-t", "nat", "-A", natChain}, r...)...)
	}

	// QUIC 链（filter）
	n.runQuiet("-N", quicChain)
	n.runQuiet("-F", quicChain)
	n.runQuiet("-D", "OUTPUT", "-j", quicChain)
	n.runQuiet("-I", "OUTPUT", "1", "-j", quicChain)
	n.runQuiet("-A", quicChain, "-p", "udp", "--sport", fmt.Sprintf("%d:%d", srcPortLo, srcPortHi), "-j", "RETURN")

	// 静态 Google 段
	for _, c := range currentConfig().GoogleCIDR {
		n.trackCIDR(c)
	}
	return nil
}

// trackCIDR 把一段地址纳入接管；返回是否是新加入。
func (n *nf) trackCIDR(cidr string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.trackLocked(cidr)
}

// parseCIDRs 预解析谷歌网段，用于判断单个 IP 是否已被段规则覆盖。
func parseCIDRs(list []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		if _, nw, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			out = append(out, nw)
		}
	}
	return out
}

// covered 判断该地址是否已被已配置的谷歌网段命中（命中则无需再插单 IP 规则）。
func (n *nf) covered(cidr string) bool {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		ip = net.ParseIP(strings.TrimSpace(cidr))
		if ip == nil {
			return false
		}
	} else if ones, bits := ipnet.Mask.Size(); ones != bits {
		// 只有单主机地址（/32）才需要判断是否已被段覆盖；
		// 段级条目自身必须照常下发，否则静态段会被自己的去重逻辑吃掉。
		return false
	}
	for _, nw := range n.nets {
		if nw.Contains(ip) {
			return true
		}
	}
	return false
}

func (n *nf) trackLocked(cidr string) bool {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" || n.tracked[cidr] {
		return false
	}
	// 段内地址已被 base 规则覆盖，重复插单 IP 规则只会让链无限膨胀。
	if n.covered(cidr) {
		return false
	}
	// 超上限按最老淘汰，避免规则无限增长拖慢包处理。
	for len(n.order) >= n.max {
		old := n.order[0]
		n.order = n.order[1:]
		delete(n.tracked, old)
		n.dropLocked(old)
	}
	n.tracked[cidr] = true
	n.order = append(n.order, cidr)
	n.addLocked(cidr)
	return true
}

func (n *nf) addLocked(cidr string) {
	n.runQuiet("-t", "nat", "-A", natChain, "-d", cidr, "-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", n.tlsPort)
	if n.httpOn {
		n.runQuiet("-t", "nat", "-A", natChain, "-d", cidr, "-p", "tcp", "--dport", "80",
			"-j", "REDIRECT", "--to-ports", n.tlsPort)
	}
	if n.quicOn {
		n.runQuiet("-A", quicChain, "-d", cidr, "-p", "udp", "--dport", "443",
			"-j", "REJECT", "--reject-with", "icmp-port-unreachable")
	}
}

func (n *nf) dropLocked(cidr string) {
	n.runQuiet("-t", "nat", "-D", natChain, "-d", cidr, "-p", "tcp", "--dport", "443",
		"-j", "REDIRECT", "--to-ports", n.tlsPort)
	if n.httpOn {
		n.runQuiet("-t", "nat", "-D", natChain, "-d", cidr, "-p", "tcp", "--dport", "80",
			"-j", "REDIRECT", "--to-ports", n.tlsPort)
	}
	if n.quicOn {
		n.runQuiet("-D", quicChain, "-d", cidr, "-p", "udp", "--dport", "443",
			"-j", "REJECT", "--reject-with", "icmp-port-unreachable")
	}
}

// TrackIP 把 DNS 解析出的真实 IP 纳入接管（精确到单个地址）。
func (n *nf) TrackIP(ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" || strings.Contains(ip, ":") {
		return // v0.1 只接管 IPv4，AAAA 直接返回空避免走 v6
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.trackLocked(ip)
}

func (n *nf) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.tracked)
}

// Down 完整拆除：删钩子、清空并删链，恢复原状。
func (n *nf) Down() {
	n.setRouteLocalnet(false)
	n.runQuiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
	n.runQuiet("-D", "OUTPUT", "-j", quicChain)
	n.runQuiet("-t", "nat", "-F", natChain)
	n.runQuiet("-t", "nat", "-X", natChain)
	n.runQuiet("-F", quicChain)
	n.runQuiet("-X", quicChain)
}

// Healthy 检查钩子是否还在（系统有时会重刷规则）。
func (n *nf) Healthy() bool {
	cmd := exec.Command(n.ipt, "-t", "nat", "-C", "OUTPUT", "-j", natChain)
	cmd.Env = []string{"PATH=/system/bin:/system/xbin:/sbin:/usr/bin:/bin"}
	return cmd.Run() == nil
}

// Watchdog 每 5s 自检一次，规则被系统清掉就补回来。
func (n *nf) Watchdog(stop <-chan struct{}, logf func(string, ...any)) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if !n.Healthy() {
				logf("netfilter 钩子丢失，重建")
				if err := n.Up(); err != nil {
					logf("重建失败: %v", err)
				}
				continue
			}
			if !n.routeLocalnetOK() {
				logf("route_localnet 被重置为 0，重新打开")
				n.setRouteLocalnet(true)
			}
			if !n.isFirstJump() {
				logf("netfilter 跳转被其它模块挤到非首位，重新置顶")
				n.runQuiet("-t", "nat", "-D", "OUTPUT", "-j", natChain)
				n.runQuiet("-t", "nat", "-I", "OUTPUT", "1", "-j", natChain)
			}
		}
	}
}

// isFirstJump 判断 OUTPUT 第一条规则是否就是指向本链的跳转。
// 其它模块（ciadpi/AdGuard）的守护会往 OUTPUT 第 1 位重插自己的规则，
// 会把本模块挤到后面，导致 uid 0 的 !dport 53 RETURN 抢先命中。
func (n *nf) isFirstJump() bool {
	out, err := exec.Command(n.ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A OUTPUT") {
			continue
		}
		line = strings.Join(strings.Fields(line), " ")
		return line == "-A OUTPUT -j "+natChain
	}
	return false
}

// hasJump 检查 OUTPUT 里是否已存在指向本链的跳转。
func (n *nf) hasJump() bool {
	out, err := exec.Command(n.ipt, "-t", "nat", "-S", "OUTPUT").Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "-j "+natChain)
}

// routeLocalnetPath 是本机回环重定向的总开关。
const routeLocalnetPath = "/proc/sys/net/ipv4/conf/all/route_localnet"

// setRouteLocalnet 写入开关值；成功返回 true。
func (n *nf) setRouteLocalnet(on bool) bool {
	v := []byte("0\n")
	if on {
		v = []byte("1\n")
	}
	if err := os.WriteFile(routeLocalnetPath, v, 0644); err != nil {
		return false
	}
	return n.routeLocalnetOK() == on
}

// routeLocalnetOK 读取当前值是否为 1。
func (n *nf) routeLocalnetOK() bool {
	b, err := os.ReadFile(routeLocalnetPath)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}
