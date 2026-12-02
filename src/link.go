// link.go 网络底座：拨号器 + 双向中继。
//
// 守护进程以 root 运行，iptables 里对 uid 0 有 RETURN 豁免，所以这里建立的
// 连接不会被自己的接管规则二次抓回，不形成回环。
package main

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// dial 直连指定地址（tcp4 + TCP_NODELAY）。
func dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// 跨境链路 RTT 高、偶发丢包，默认缓冲撑不满带宽；显式放大后
		// 大页面（translate/gemini/drive）的正文下载不再卡在 TCP 窗口上。
		_ = tc.SetReadBuffer(4 << 20)
		_ = tc.SetWriteBuffer(2 << 20)
	}
	return c, nil
}

// session 一次转发会话的结果。上下行字节数用来识别「握手通但数据被吞」的假活出口。
type session struct {
	up, down int64
	alive    time.Duration
	reset    bool
}

// relay 双向转发，任一侧结束即半关闭对侧，两侧都结束后关闭。
func relay(client, upstream net.Conn) session {
	start := time.Now()
	var up, down int64
	var reset bool
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, client)
		mu.Lock()
		up = n
		mu.Unlock()
		halfClose(upstream)
	}()
	go func() {
		defer wg.Done()
		n, err := io.Copy(client, upstream)
		mu.Lock()
		down = n
		bad := err != nil
		if bad {
			reset = true
		}
		mu.Unlock()
		if bad {
			// 上游异常断开，直接切断客户端，避免半死连接吊住。
			_ = client.Close()
		}
		halfClose(client)
	}()
	wg.Wait()
	_ = client.Close()
	_ = upstream.Close()
	mu.Lock()
	defer mu.Unlock()
	return session{up: up, down: down, alive: time.Since(start), reset: reset}
}

func halfClose(c net.Conn) {
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
		return
	}
	_ = c.Close()
}
