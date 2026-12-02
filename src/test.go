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
	"path/filepath"
	"sync"
	"sync/atomic"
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
	ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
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
	// 所有 (策略, IP) 组合一次性并发：原先两组策略串行，每失败一组就白等
	// 一个超时，自检因此多花 2.5 秒。
	type r struct {
		ok  bool
		ms  int64
		err error
	}
	total := len(plans) * len(ips)
	ch := make(chan r, total)
	for _, pl := range plans {
		pl := pl
		for _, ip := range ips {
			go func(ip string) {
				ok, ms, err := handshake(net.JoinHostPort(ip, "443"), sni, &pl)
				ch <- r{ok, ms, err}
			}(ip)
		}
	}
	best := int64(-1)
	var last error
	for i := 0; i < total; i++ {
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
	// 先用持久化缓存里的地址当底子，再做一轮小规模补验：
	// 全量扫 200 个地址要十几秒，自检没必要从零开始。
	cc := newConnCache(filepath.Join(filepath.Dir(cfg.StatusPath), "ipcache.json"), func(string, ...any) {})
	res := newResolver(cfg, st, pool, up, func(string, ...any) {})
	res.disk = cc
	// 直接用磁盘里已验证过的地址填池，再补一轮小规模验证；
	// 全量扫 80 个地址要好几秒，自检没必要每次从零开始。
	for _, ips := range cc.All() {
		pool.AddVerified(ips)
	}
	if pool.Size() == 0 {
		pool.Refresh(40)
	}

	domains := []string{"www.google.com", "www.gstatic.com", "mail.google.com", "www.youtube.com"}
	// 磁盘里按 SNI 记下的胜出出口先灌进分池：否则新进程的 sniMap 是空的，
	// 每个域名都得现场重扫一轮（mail.google.com 曾因此单独花 3.8 秒）。
	for _, d := range domains {
		if ip := cc.GetStraw(d); ip != "" {
			pool.AddSNI(d, ip, 50*time.Millisecond)
		}
	}
	items := make([]testItem, len(domains))
	var pass int64
	// 四个域名并发跑：串行时最坏要 4×(DNS+直连+分片) ≈ 40 秒，
	// 用户点一下自检要干等，没必要。
	var wg sync.WaitGroup
	for idx, d := range domains {
		wg.Add(1)
		go func(idx int, d string) {
			defer wg.Done()
			it := testItem{Domain: d}
			t0 := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			ips, err := res.ResolveA(ctx, d)
			cancel()
			it.DoHMs = time.Since(t0).Milliseconds()
			if err != nil || len(ips) == 0 {
				it.Error = "DNS 失败: " + errText(err)
				items[idx] = it
				return
			}
			it.IP = ips[0]
			addr := net.JoinHostPort(it.IP, "443")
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
			// 直连与分片并行：直连在墙内基本是等超时（4 秒），
			// 串行等它纯属浪费，两者互不影响，成绩各算各的。
			var derr, ferr error
			var wg2 sync.WaitGroup
			wg2.Add(2)
			go func() {
				defer wg2.Done()
				it.DirectOK, it.DirectMs, derr = handshake(addr, d, nil)
			}()
			go func() {
				defer wg2.Done()
				it.FragOK, it.FragMs, ferr = handshakeMulti(cands, d, &f)
			}()
			wg2.Wait()
			if !it.FragOK && ferr != nil {
				it.Error = "分片 " + ferr.Error()
			} else if !it.DirectOK && derr != nil {
				it.Error = "直连 " + derr.Error()
			}
			if it.FragOK {
				atomic.AddInt64(&pass, 1)
			}
			items[idx] = it
		}(idx, d)
	}
	wg.Wait()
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
