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
	// 兜底补端口。候选地址理论上都是 host:port，但上游只要有一处漏拼，
	// 这条候选就会以「missing port in address」秒失败，白吃一整轮 700ms。
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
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
	return relayWith(client, upstream, 0)
}

// relayEarly 与 relay 相同，但带假活早停：客户端已经发出数据、而入口方向
// 持续 early 时长一个字节都没回，就判定这条出口「握手通但数据被吞」，
// 立刻切断两端。浏览器会自己换一条连接重试，而该出口已被标坏，下一次
// 直接绕开。原来要等客户端自己超时（3 秒以上），用户看到的是长时间转圈。
func relayEarly(client, upstream net.Conn, early time.Duration) session {
	return relayWith(client, upstream, early)
}

// cntReader 让转发方向的字节数实时可读，供早停看门狗判断。
type cntReader struct {
	r  io.Reader
	n  *int64
	mu *sync.Mutex
}

func (c cntReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.mu.Lock()
		*c.n += int64(n)
		c.mu.Unlock()
	}
	return n, err
}

func relayWith(client, upstream net.Conn, early time.Duration) session {
	start := time.Now()
	var up, down int64
	var reset bool
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	if early > 0 {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			upSince := time.Time{}
			for {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Millisecond):
				}
				mu.Lock()
				u, d := up, down
				mu.Unlock()
				if d > 0 {
					return // 已经收到下行，这条出口是真的
				}
				if u > 0 && upSince.IsZero() {
					upSince = time.Now()
				}
				if !upSince.IsZero() && time.Since(upSince) >= early {
					_ = client.Close()
					_ = upstream.Close()
					return
				}
			}
		}()
	}

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, cntReader{client, &up, &mu})
		mu.Lock()
		if up < n {
			up = n
		}
		mu.Unlock()
		halfClose(upstream)
	}()
	go func() {
		defer wg.Done()
		n, err := io.Copy(client, cntReader{upstream, &down, &mu})
		mu.Lock()
		if down < n {
			down = n
		}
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
