// gsnishaper: 只接管 Google 的转发加速守护进程（无 TUN、无全局代理）。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const binVersion = "0.5.21"

func main() {
	if len(os.Args) < 2 {
		fmt.Println("用法: gsnishaper <run|ctl|test|rules|version|status>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		runDaemon()
	case "ctl":
		ctlCLI(os.Args[2:])
	case "test":
		runTest()
	case "rules":
		rulesCLI(os.Args[2:])
	case "cfg":
		cfgCLI(os.Args[2:])
	case "status":
		// 必须读 status.json，而不是 config.json：过去把配置路径当状态路径，
		// 反序列化后 Running 恒为 false，WebUI 永远显示「未运行」。
		sp := defaultConfig().StatusPath
		if c, e := loadConfig(cfgFile()); e == nil && c.StatusPath != "" {
			sp = c.StatusPath
		}
		st, err := readStatusFile(sp)
		if err != nil {
			fmt.Println(`{"running":false}`)
			return
		}
		b, _ := json.Marshal(st)
		fmt.Println(string(b))
	case "version":
		fmt.Println(binVersion)
	default:
		fmt.Println("未知命令")
		os.Exit(2)
	}
}

type daemon struct {
	cfg    *Config
	logw   *rotatingWriter
	st     *stats
	nf     *nf
	res    *resolver
	dns    *dnsSrv
	rd     *redir
	pool   *ipPool
	ctl    *ctlServer
	stopFn func()
}

func (d *daemon) status() Status {
	best := ""
	if d.pool != nil {
		best, _ = d.pool.Best()
	}
	return buildStatus(d.st, d.cfg, d.nf.Count(), d.res.Node(), d.pool.Size(), best)
}

func (d *daemon) writeStatus() {
	st := d.status()
	_ = atomicWriteJSON(d.cfg.StatusPath, st)
}

func (d *daemon) reload(req ctlReq) (string, error) {
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		return "", err
	}
	if req.Frag != nil {
		cfg.Fragment = *req.Frag
		if err := saveConfig(configPath, cfg); err != nil {
			return "", err
		}
	}
	if req.QUIC != nil {
		cfg.QUICBlock = *req.QUIC
		if err := saveConfig(configPath, cfg); err != nil {
			return "", err
		}
	}
	if req.HTTP != nil {
		cfg.HTTPRedirect = *req.HTTP
		if err := saveConfig(configPath, cfg); err != nil {
			return "", err
		}
	}
	cfgMu.Lock()
	curCfg = cfg
	cfgMu.Unlock()
	d.cfg = cfg
	d.rd.setFrag(cfg.Fragment)
	// 分片参数与 QUIC/HTTP 开关变化后重建规则，保证立即生效。
	d.nf.httpOn = cfg.HTTPRedirect
	d.nf.quicOn = cfg.QUICBlock
	if err := d.nf.Up(); err != nil {
		return "", err
	}
	d.writeStatus()
	return "配置已生效", nil
}

func runDaemon() {
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	// 配置里的 version 可能停留在旧版（升级时保留旧配置），
	// 显示版本一律以当前二进制为准并回写，避免 WebUI/状态显示滞后。
	if cfg.Version != binVersion {
		cfg.Version = binVersion
		_ = saveConfig(configPath, cfg)
	}
	logw, err := newRotatingWriter(cfg.LogPath, cfg.LogMaxKB, cfg.LogKeep)
	if err != nil {
		log.Fatalf("日志初始化失败: %v", err)
	}
	log.SetOutput(logw)
	log.SetFlags(log.LstdFlags)
	logf := func(f string, a ...any) { log.Printf(f, a...) }

	st := newStats()
	enableTFO(logf)
	local := detectLocalDNS()
	n := newNF(cfg)
	n.localDNS = local
	if err := n.Up(); err != nil {
		logf("规则安装失败: %v", err)
	}
	if local != "" {
		cfg.UpstreamDNS = append([]string{local}, cfg.UpstreamDNS...)
		logf("检测到本地 DNS %s，非谷歌查询继续交给它", local)
	}
	up := newDialer(cfg.Upstream)
	pool := newIPPool(cfg, up, logf)
	res := newResolver(cfg, st, pool, up, logf)
	// 连接缓存：把上次的解析结果与胜出出口落盘，重启后不用重新冷查 DoH。
	cc := newConnCache(filepath.Join(filepath.Dir(cfg.StatusPath), "ipcache.json"), logf)
	res.disk = cc
	ds := newDNSSrv(cfg, res, n, st, logf)
	stopDNS, err := ds.start()
	if err != nil {
		log.Fatalf("DNS 端口 %s 无法监听（可能已有实例在跑）: %v", cfg.DNSListen, err)
	}

	rd := newRedir(cfg, st, up, pool, logf)
	rd.cc = cc
	rd.cache = cc
	if err := rd.start(); err != nil {
		stopDNS()
		log.Fatalf("TLS 接管端口 %s 无法监听（可能已有实例在跑）: %v", cfg.TLSListen, err)
	}

	d := &daemon{cfg: cfg, logw: logw, st: st, nf: n, res: res, dns: ds, rd: rd, pool: pool}

	ctl := &ctlServer{
		path:     cfg.ControlPath,
		statusFn: d.status,
		reloadFn: d.reload,
	}
	if err := ctl.start(); err != nil {
		logf("控制通道启动失败: %v", err)
	}
	d.ctl = ctl

	// 给 WebUI 用的回环接口：Magisk 上没有 KernelSU 后端时页面拿不到 ksu.exec，
	// 只能靠这个口读取状态与下发动作。
	if stopAPI, aerr := startWebAPI(logf); aerr == nil {
		defer stopAPI()
	} else {
		logf("WebUI 本地接口启动失败: %v", aerr)
	}

	// pid 文件
	_ = os.MkdirAll(filepath.Dir(cfg.ControlPath), 0o755)
	_ = os.WriteFile(filepath.Join(filepath.Dir(cfg.ControlPath), "gsnishaper.pid"),
		[]byte(strconv.Itoa(os.Getpid())), 0o644)

	stopCh := make(chan struct{})
	go pool.Run(stopCh)
	go cc.Run(stopCh)
	// 把磁盘记住的「域名 -> 胜出出口」灌进分池：不灌的话，重启后第一个
	// 连接的分池是空的，要现场扫一轮才敢用，白白多几百毫秒。
	for sni, ip := range cc.StrawAll() {
		pool.AddSNI(sni, ip, 30*time.Millisecond)
	}
	// 预热常用谷歌域名：每个域名用自己的 SNI 验一个可用 IP，避免浏览器首屏干等。
	// 预热：覆盖谷歌与 YouTube 全链路域名，且并发进行。
	// 串行预热 8 个域名在最坏情况下要几十秒，用户早就在等首屏了。
	// 预热 + 周期保活：每 8 分钟把这批高频域名过一遍。
	// 缓存没过期时是纯内存命中，几乎零成本；过期则自动后台刷新，
	// 保证用户任何时刻点开谷歌/YouTube 都是热的。
	go func() {
		warmDomains := []string{
			"www.google.com", "www.gstatic.com", "www.google.com.hk", "accounts.google.com",
			"www.youtube.com", "youtubei.googleapis.com", "i.ytimg.com", "www.googlevideo.com",
			"play.googleapis.com", "www.googleapis.com", "fonts.gstatic.com", "ssl.gstatic.com",
		}
		tk := time.NewTicker(5 * time.Minute)
		defer tk.Stop()
		for {
			var wg sync.WaitGroup
			for _, d := range warmDomains {
				wg.Add(1)
				go func(d string) {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					_, _ = res.ResolveA(ctx, d)
					cancel()
				}(d)
			}
			wg.Wait()
			cc.Flush()
			logf("预热完成，常用域名已就绪")
			select {
			case <-stopCh:
				return
			case <-tk.C:
			}
		}
	}()
	go n.Watchdog(stopCh, logf)

	// 心跳：每 5 秒刷新 status.json，WebUI 据此判断存活
	tk := time.NewTicker(5 * time.Second)
	go func() {
		for range tk.C {
			d.writeStatus()
		}
	}()
	d.writeStatus()
	logf("已启动 v%s: DNS=%s TLS=%s 静态段=%d", binVersion, cfg.DNSListen, cfg.TLSListen, n.Count())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		if d.ctl != nil {
			d.ctl.stopFn = func() { sig <- syscall.SIGTERM }
		}
	}()
	<-sig

	close(stopCh)
	cc.Flush()
	tk.Stop()
	logf("正在退出，清理规则")
	ctl.close()
	rd.stop()
	stopDNS()
	n.Down()
	// 停止时保留配置快照，只把运行标记置 false：否则 WebUI 与 status 会显示参数全 0，像是配置丢了。
	final := d.status()
	final.Running = false
	final.UptimeSec = 0
	_ = atomicWriteJSON(cfg.StatusPath, final)
	logw.Close()
}

func ctlCLI(args []string) {
	if len(args) == 0 {
		fmt.Println("用法: gsnishaper ctl <status|reload|stop|frag>")
		os.Exit(2)
	}
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		fmt.Println(`{"ok":false}`)
		os.Exit(1)
	}
	req := ctlReq{Cmd: args[0]}
	switch args[0] {
	case "frag":
		// gsnishaper ctl frag <records> <interval_ms> [modMinor 0/1]
		if len(args) < 3 {
			fmt.Println(`{"ok":false,"error":"参数不足"}`)
			os.Exit(2)
		}
		rec, _ := strconv.Atoi(args[1])
		iv, _ := strconv.Atoi(args[2])
		f := cfg.Fragment
		if rec > 0 {
			f.Records = rec
		}
		if iv >= 0 {
			f.IntervalMs = iv
		}
		req.Frag = &f
		req.Cmd = "reload"
	}
	resp, err := ctlCall(cfg.ControlPath, req)
	if err != nil {
		// 守护进程不可用时回落到状态文件，避免 WebUI 一片空白
		if args[0] == "status" {
			st, e := readStatusFile(cfgFile())
			if e == nil {
				b, _ := json.Marshal(ctlResp{OK: true, Status: &st})
				fmt.Println(string(b))
				return
			}
			fmt.Println(`{"ok":false,"error":"守护进程未运行"}`)
			return
		}
		fmt.Printf("{\"ok\":false,\"error\":%q}\n", err.Error())
		return
	}
	b, _ := json.Marshal(resp)
	fmt.Println(string(b))
}

func rulesCLI(args []string) {
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		fmt.Println("配置错误:", err)
		os.Exit(1)
	}
	n := newNF(cfg)
	if len(args) == 0 {
		fmt.Println("用法: gsnishaper rules <up|down>")
		os.Exit(2)
	}
	switch args[0] {
	case "up":
		if err := n.Up(); err != nil {
			fmt.Println("失败:", err)
			os.Exit(1)
		}
		fmt.Println("规则已安装，接管条目:", n.Count())
	case "down":
		n.Down()
		fmt.Println("规则已移除")
	}
}

func readStatusFile(path string) (Status, error) {
	var st Status
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(b, &st)
	if err == nil && st.Running {
		// 心跳超过 30s 视为已死，避免 WebUI 显示假在线
		if fi, e := os.Stat(path); e == nil && time.Since(fi.ModTime()) > 30*time.Second {
			st.Running = false
		}
	}
	return st, err
}

// enableTFO 打开内核 TCP Fast Open 的客户端位。
// 内核默认值是 0，此时 dialer 里设的 TCP_FASTOPEN_CONNECT 完全不生效，
// 每个新连接白白多一个 RTT（到谷歌约 200ms）。模块自启时顺手置 1，
// 不改其它任何网络参数，重启后由模块自己恢复。
func enableTFO(logf func(string, ...any)) {
	const p = "/proc/sys/net/ipv4/tcp_fastopen"
	b, err := os.ReadFile(p)
	if err == nil && strings.TrimSpace(string(b)) != "0" {
		return
	}
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		logf("开启 TCP Fast Open 失败（不影响可用性）: %v", err)
		return
	}
	logf("已开启内核 TCP Fast Open（客户端），新连接省一个 RTT")
}
