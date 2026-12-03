package main

import (
	"os"
	"os/exec"
	"strings"
)

// 跨境链路是「高带宽 × 高延迟」，吞吐上限由窗口决定：
// socket 级缓冲只决定单条连接能塞多少，内核 tcp_rmem/tcp_wmem 与拥塞控制
// 才决定真实速度。BBR 不做丢包驱动的降窗，长肥管道下比 cubic 快数倍。
const (
	tuneRmemMax = "4194304"
	tuneWmemMax = "4194304"
	tuneTCPRmem = "4096 262144 4194304"
	tuneTCPWmem = "4096 262144 4194304"
)

type tuneItem struct {
	path string
	old  string
}

// tuneTCP 放大内核收发缓冲并尽量切到 BBR，返回还原函数。
// 只有真正写成功的项才会记录旧值，未生效的部分不会影响系统。
func tuneTCP(logf func(string, ...any)) func() {
	var saved []tuneItem
	// 返回 (是否可写, 是否真的改了)。已经是目标值就不打日志，
	// 否则每次进程重启都会刷 5 行同样的内容，512KB 日志很快被顶掉。
	write := func(path, val string) (bool, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			return false, false
		}
		old := strings.TrimSpace(string(b))
		if old == val {
			return true, false
		}
		if err := os.WriteFile(path, []byte(val+"\n"), 0o644); err != nil {
			return false, false
		}
		saved = append(saved, tuneItem{path, old})
		return true, true
	}

	// BBR 需要内核模块先加载；没有就安静地继续用原算法。
	_ = exec.Command("modprobe", "tcp_bbr").Run()
	avail, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if strings.Contains(string(avail), "bbr") {
		if ok, changed := write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr"); ok && changed {
			logf("拥塞控制已切换为 bbr")
		}
	} else {
		logf("内核无 bbr，保持原有拥塞控制")
	}

	for _, it := range [][2]string{
		{"/proc/sys/net/core/rmem_max", tuneRmemMax},
		{"/proc/sys/net/core/wmem_max", tuneWmemMax},
		{"/proc/sys/net/ipv4/tcp_rmem", tuneTCPRmem},
		{"/proc/sys/net/ipv4/tcp_wmem", tuneTCPWmem},
	} {
		if ok, changed := write(it[0], it[1]); ok && changed {
			logf("缓冲已放大 %s = %s", it[0], it[1])
		}
	}

	return func() {
		for i := len(saved) - 1; i >= 0; i-- {
			_ = os.WriteFile(saved[i].path, []byte(saved[i].old+"\n"), 0o644)
		}
	}
}
