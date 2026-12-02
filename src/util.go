// util.go: 带标记的拨号器（防劫持回环）、限量日志、原子写状态文件。
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// 守护进程自身出站使用固定源端口段，配合 iptables --sport 放行，避免被自己的劫持链二次捕获。
// 不能用 SO_MARK：Android 的策略路由把 mark 当网络标识，乱设会导致 network unreachable。
const (
	srcPortLo = 61000
	srcPortHi = 61999
)

var srcPort uint32 = srcPortLo - 1

func nextSrcPort() int {
	for {
		p := int(atomic.AddUint32(&srcPort, 1))
		if p > srcPortHi {
			atomic.StoreUint32(&srcPort, srcPortLo)
			continue
		}
		return p
	}
}

func markedDialer(timeout time.Duration) *net.Dialer {
	port := nextSrcPort()
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if strings.Contains(network, "6") {
				return nil
			}
			var serr error
			_ = c.Control(func(fd uintptr) {
				// TCP Fast Open：握手数据随 SYN 一起发出，省掉一个 RTT。
				// 内核/中间设备不支持时自动回退普通三次握手，没有副作用。
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, 30 /* TCP_FASTOPEN_CONNECT */, 1)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
				serr = unix.Bind(int(fd), &unix.SockaddrInet4{Port: port})
			})
			if serr != nil && (errors.Is(serr, unix.EADDRINUSE) || errors.Is(serr, unix.EPERM) || errors.Is(serr, unix.EACCES)) {
				return nil
			}
			return serr
		},
	}
}

// rotatingWriter 日志按大小轮转，超限截断，绝不无限增长。
type rotatingWriter struct {
	mu   sync.Mutex
	path string
	max  int64
	keep int
	f    *os.File
	size int64
}

func newRotatingWriter(path string, maxKB, keep int) (*rotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	w := &rotatingWriter{path: path, max: int64(maxKB) * 1024, keep: keep}
	if st, err := os.Stat(path); err == nil {
		w.size = st.Size()
	}
	return w, w.open()
}

func (w *rotatingWriter) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if st, err := f.Stat(); err == nil {
		w.size = st.Size()
	}
	w.f = f
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.max {
		w.f.Close()
		for i := w.keep; i >= 1; i-- {
			src := fmt.Sprintf("%s.%d", w.path, i)
			dst := fmt.Sprintf("%s.%d", w.path, i+1)
			if i == w.keep {
				os.Remove(dst)
			}
			os.Rename(src, dst)
		}
		os.Rename(w.path, w.path+".1")
		w.size = 0
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		return w.f.Close()
	}
	return nil
}

// atomicWriteJSON 状态文件原子写，WebUI 读到的永远是完整 JSON。
func atomicWriteJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeAll 是 io.Copy 的替代，带半关闭支持。
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	select {
	case <-done:
	case <-time.After(5 * time.Minute):
	}
	a.Close()
	b.Close()
}

// relayStats 与 relay 相同，但统计「客户端 -> 上游」方向发了多少字节、
// 整段会话活了多久。用来判断某个出口是不是「握手能过、随后立刻被重置」
// 的假活地址：这种地址必须拉黑，否则会被当成可用出口反复复用。
func relayStats(a, b net.Conn) (up, down int64, alive time.Duration, rst bool) {
	start := time.Now()
	var upN, downN int64
	var rstFlag bool
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn, cnt *int64, rstFlag *bool) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					if rstFlag != nil && strings.Contains(werr.Error(), "reset") {
						*rstFlag = true
					}
					break
				}
				if cnt != nil {
					atomic.AddInt64(cnt, int64(n))
				}
			}
			if err != nil {
				// RST 与正常 FIN 语义不同：FIN 是服务端正常收尾，
				// RST 是被干扰/中断，是判断「假活出口」最可靠的信号。
				if rstFlag != nil && strings.Contains(err.Error(), "reset") {
					*rstFlag = true
				}
				break
			}
		}
		if c, ok := dst.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(b, a, &upN, nil)
	go cp(a, b, &downN, &rstFlag)
	select {
	case <-done:
		// 一个方向结束后不要立刻全关：先给另一个方向最多 3 秒自然收尾，
		// 否则「谁先关谁把对方掐成 use of closed」，真实的 RST 永远采集不到，
		// 假活出口就识别不出来（曾因此整站 000 却无一条拉黑记录）。
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	case <-time.After(5 * time.Minute):
	}
	a.Close()
	b.Close()
	return atomic.LoadInt64(&upN), atomic.LoadInt64(&downN), time.Since(start), rstFlag
}

// fixedPortDialer 绑定固定本地源端口，用于把非谷歌查询交回本机 AdGuard 时
// 不被自身的 53/55142 劫持规则再次抓走（配对 iptables --sport 53535 RETURN）。
func fixedPortDialer(timeout time.Duration, port int) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			if strings.Contains(network, "6") {
				return nil
			}
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = unix.Bind(int(fd), &unix.SockaddrInet4{Port: port})
			})
			if serr != nil && (errors.Is(serr, unix.EADDRINUSE) || errors.Is(serr, unix.EPERM) || errors.Is(serr, unix.EACCES)) {
				return nil
			}
			return serr
		},
	}
}
