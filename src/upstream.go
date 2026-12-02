// upstream.go: 出口层。默认直连；配置后只把「被接管的谷歌连接」送进出站，
// 支持 SOCKS5 / HTTP CONNECT 两种最常见的本地或远端出口。
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type UpstreamCfg struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"` // socks5 | http
	Addr     string `json:"addr"`
	Username string `json:"username"`
	Password string `json:"password"`
	Timeout  int    `json:"timeout_ms"`
}

type dialer struct {
	cfg UpstreamCfg
}

func newDialer(cfg UpstreamCfg) *dialer {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8000
	}
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	return &dialer{cfg: cfg}
}

// Dial 按配置走直连或上游；target 形如 1.2.3.4:443。
func (d *dialer) Dial(ctx context.Context, target string) (net.Conn, error) {
	if !d.cfg.Enabled || d.cfg.Addr == "" {
		return markedDialer(time.Duration(d.cfg.Timeout) * time.Millisecond).DialContext(ctx, "tcp", target)
	}
	if d.cfg.Type == "http" {
		return d.dialHTTP(ctx, target)
	}
	return d.dialSOCKS5(ctx, target)
}

func (d *dialer) dialSOCKS5(ctx context.Context, target string) (net.Conn, error) {
	c, err := markedDialer(5 * time.Second).DialContext(ctx, "tcp", d.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("连接出口 %s 失败: %w", d.cfg.Addr, err)
	}
	deadline := time.Now().Add(time.Duration(d.cfg.Timeout) * time.Millisecond)
	_ = c.SetDeadline(deadline)
	fail := func(e error) (net.Conn, error) {
		c.Close()
		return nil, e
	}

	// 握手：优先无认证，配置了用户名再带上用户名密码认证。
	if d.cfg.Username != "" {
		if _, err := c.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(err)
		}
	} else {
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return fail(err)
		}
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 5 {
		return fail(fmt.Errorf("SOCKS5 版本不符"))
	}
	switch buf[1] {
	case 0x00:
	case 0x02:
		u, p := d.cfg.Username, d.cfg.Password
		req := append([]byte{1, byte(len(u))}, []byte(u)...)
		req = append(req, byte(len(p)))
		req = append(req, []byte(p)...)
		if _, err := c.Write(req); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(c, buf); err != nil {
			return fail(err)
		}
		if buf[1] != 0 {
			return fail(fmt.Errorf("SOCKS5 认证失败"))
		}
	default:
		return fail(fmt.Errorf("SOCKS5 不支持的认证方式: %d", buf[1]))
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0}
	if ip != nil {
		req = append(req, 1)
		req = append(req, ip...)
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("域名过长"))
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}

	// 应答：VER REP RSV ATYP ADDR PORT
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return fail(err)
	}
	if head[1] != 0 {
		return fail(fmt.Errorf("SOCKS5 拒绝连接: %d", head[1]))
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		skip = int(l[0])
	default:
		return fail(fmt.Errorf("SOCKS5 未知地址类型"))
	}
	if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func (d *dialer) dialHTTP(ctx context.Context, target string) (net.Conn, error) {
	c, err := markedDialer(5 * time.Second).DialContext(ctx, "tcp", d.cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("连接出口 %s 失败: %w", d.cfg.Addr, err)
	}
	_ = c.SetDeadline(time.Now().Add(time.Duration(d.cfg.Timeout) * time.Millisecond))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if d.cfg.Username != "" {
		// 简化处理：仅在用户名密码均存在时使用 Basic
		req += "Proxy-Authorization: Basic " + basicAuth(d.cfg.Username, d.cfg.Password) + "\r\n"
	}
	req += "\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := br.ReadString('\n')
	if err != nil {
		c.Close()
		return nil, err
	}
	if !strings.Contains(resp, " 200") {
		c.Close()
		return nil, fmt.Errorf("HTTP 出口拒绝: %s", strings.TrimSpace(resp))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// 极少见：出口在响应头后立刻带了数据，用包装连接保留。
		return &bufConn{Conn: c, r: br}, nil
	}
	return c, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func basicAuth(u, p string) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	src := []byte(u + ":" + p)
	var out []byte
	for i := 0; i < len(src); i += 3 {
		var b [3]byte
		n := copy(b[:], src[i:])
		out = append(out, table[b[0]>>2])
		out = append(out, table[(b[0]&0x03)<<4|b[1]>>4])
		if n > 1 {
			out = append(out, table[(b[1]&0x0f)<<2|b[2]>>6])
		} else {
			out = append(out, '=')
		}
		if n > 2 {
			out = append(out, table[b[2]&0x3f])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
