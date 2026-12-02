// test.go: 连通性自检。分别做「不分片直连握手」和「分片握手」，
// 用来判断当前线路到底卡在哪一层：DNS、TCP、还是 TLS 握手被识别。
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/SnishaperTeam/snishaper-core/tlsfrag"
)

type testItem struct {
	Domain   string `json:"domain"`
	IP       string `json:"ip"`
	DoHMs    int64  `json:"doh_ms"`
	DirectOK bool   `json:"direct_ok"`
	DirectMs int64  `json:"direct_ms"`
	FragOK   bool   `json:"frag_ok"`
	FragMs   int64  `json:"frag_ms"`
	Error    string `json:"error,omitempty"`
}

type fragConn struct {
	net.Conn
	cfg  FragConfig
	done bool
}

func (f *fragConn) Write(b []byte) (int, error) {
	if !f.done && len(b) > 6 && b[0] == tlsfrag.TlsHandshakeRecord {
		f.done = true
		rec := append([]byte(nil), b...)
		_, sniPos, sniLen, _, err := tlsfrag.ParseClientHello(rec)
		if err == nil && sniPos > 0 && sniLen > 0 {
			err = tlsfrag.SendRecords(
				f.Conn, rec, sniPos, sniLen,
				f.cfg.Records, f.cfg.Segments,
				f.cfg.OOB, f.cfg.OOBEx, f.cfg.ModMinorVer,
				f.cfg.HeaderSplit, f.cfg.AltRecordVer,
				time.Duration(f.cfg.IntervalMs)*time.Millisecond,
			)
			if err == nil {
				return len(b), nil
			}
			return 0, err
		}
		return f.Conn.Write(b)
	}
	return f.Conn.Write(b)
}

func handshake(addr, sni string, frag *FragConfig) (bool, int64, error) {
	start := time.Now()
	d := markedDialer(6 * time.Second)
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return false, 0, err
	}
	defer conn.Close()
	var c net.Conn = conn
	if frag != nil {
		c = &fragConn{Conn: conn, cfg: *frag}
	}
	tc := tls.Client(c, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, RootCAs: rootCAs()})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	return true, time.Since(start).Milliseconds(), nil
}

// handshakeMulti 与转发路径保持一致：对多个候选 IP、多组分片策略并发握手，
// 任一成功即算通过。只试单个 IP 会把「线路抖动」误报成模块故障。
func handshakeMulti(ips []string, sni string, base *FragConfig) (bool, int64, error) {
	plans := []FragConfig{*base}
	p2 := *base
	p2.Records = 8
	p2.IntervalMs = 20
	plans = append(plans, p2)
	var last error
	for _, pl := range plans {
		type r struct {
			ok  bool
			ms  int64
			err error
		}
		ch := make(chan r, len(ips))
		for _, ip := range ips {
			go func(ip string) {
				ok, ms, err := handshake(net.JoinHostPort(ip, "443"), sni, &pl)
				ch <- r{ok, ms, err}
			}(ip)
		}
		best := int64(-1)
		for range ips {
			v := <-ch
			if v.ok && (best < 0 || v.ms < best) {
				best = v.ms
			}
			if v.err != nil {
				last = v.err
			}
		}
		if best >= 0 {
			return true, best, nil
		}
	}
	return false, 0, last
}

func runTest() {
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		fmt.Printf("{\"ok\":false,\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
	st := newStats()
	up := newDialer(cfg.Upstream)
	pool := newIPPool(cfg, up, func(string, ...any) {})
	pool.Refresh(200)
	res := newResolver(cfg, st, pool, up, func(string, ...any) {})
	domains := []string{"www.google.com", "www.gstatic.com", "mail.google.com", "www.youtube.com"}
	items := make([]testItem, 0, len(domains))
	pass := 0
	for _, d := range domains {
		it := testItem{Domain: d}
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		ips, err := res.ResolveA(ctx, d)
		cancel()
		it.DoHMs = time.Since(t0).Milliseconds()
		if err != nil || len(ips) == 0 {
			it.Error = "DNS 失败: " + errText(err)
			items = append(items, it)
			continue
		}
		it.IP = ips[0]
		addr := net.JoinHostPort(it.IP, "443")
		var derr, ferr error
		it.DirectOK, it.DirectMs, derr = handshake(addr, d, nil)
		f := cfg.Fragment
		cands := []string{it.IP}
		for _, ip := range pool.Top(5) {
			if ip != it.IP {
				cands = append(cands, ip)
			}
		}
		if len(cands) > 6 {
			cands = cands[:6]
		}
		it.FragOK, it.FragMs, ferr = handshakeMulti(cands, d, &f)
		if !it.FragOK && ferr != nil {
			it.Error = "分片 " + ferr.Error()
		} else if !it.DirectOK && derr != nil {
			it.Error = "直连 " + derr.Error()
		}
		if it.FragOK {
			pass++
		}
		items = append(items, it)
	}
	out := map[string]any{"ok": pass > 0, "pass": pass, "total": len(domains), "doh": res.Node(), "pool": pool.Size(), "items": items}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func errText(err error) string {
	if err == nil {
		return "空结果"
	}
	return err.Error()
}
