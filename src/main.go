// main.go Google Accelerator 守护进程入口。
//
// 只做一件事：让手机上的谷歌系服务在本网络可用、稳定。
// 全部状态以「真实握手是否成功」为准，不做任何全局接管，其余流量零改动。
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const appVersion = "1.6.2"

func main() {
	hardenOOM()

	if len(os.Args) < 2 {
		fmt.Println("用法: gdirect <run|ctl|status|rules|version>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		runDaemon()
	case "ctl":
		ctlCLI(os.Args[2:])
	case "status":
		st, err := readStatus(defaultStatusPath())
		if err != nil {
			fmt.Println(`{"running":false}`)
			return
		}
		b, _ := json.Marshal(st)
		fmt.Println(string(b))
	case "rules":
		rulesCLI(os.Args[2:])
	case "version":
		fmt.Println(appVersion)
	default:
		fmt.Println("未知命令")
		os.Exit(2)
	}
}

// hardenOOM 把自身 oom 分数压到 -1000（PER_SYSTEM 级）。
// 国内 ROM 的 boot_clear 与 lmkd 会按分数成批清后台，主进程一旦被选中，
// 整条自愈链都会跟着抖；写 -1000 后不再进入候选名单。
func hardenOOM() {
	if b, err := os.ReadFile("/proc/self/oom_score_adj"); err == nil {
		if strings.TrimSpace(string(b)) == "-1000" {
			return
		}
	}
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-1000"), 0)
}

// daemon 把各层装在一起，负责装配、重载与退出清理。
type daemon struct {
	cfg  *settings
	logw *rotatingWriter
	st   *state
	fw   *firewall
	res  *resolver
	dns  *dnsServer
	px   *proxy
	ctl  *ctlServer
}

func (d *daemon) status() status {
	return d.st.snapshot(d.cfg, d.fw.count(), d.res.nodeName(), d.res.cacheSize(), true)
}

func (d *daemon) writeStatus() {
	_ = writeJSONAtomic(d.cfg.statusFile(), d.status())
}

// reload 重新读盘并让新参数立即生效。
func (d *daemon) reload(req ctlRequest) (string, error) {
	path := settingsFile()
	cfg, err := loadSettings(path)
	if err != nil {
		return "", err
	}
	changed := false
	if req.Rec > 0 {
		cfg.Frag.Records = req.Rec
		changed = true
	}
	if req.Iv > 0 {
		cfg.Frag.IntervalMs = req.Iv
		changed = true
	}
	if strings.HasPrefix(req.Cmd, "quic:") {
		cfg.QUICBlock = strings.HasSuffix(req.Cmd, "1")
		changed = true
	}
	if strings.HasPrefix(req.Cmd, "http:") {
		cfg.HTTPRedirect = strings.HasSuffix(req.Cmd, "1")
		changed = true
	}
	if changed {
		cfg.repair()
		if err := saveSettings(path, cfg); err != nil {
			return "", err
		}
	}
	publish(cfg)
	d.cfg = cfg
	d.px.cfg = cfg
	d.res.cfg = cfg
	d.fw.httpOn = cfg.HTTPRedirect
	d.fw.quicOn = cfg.QUICBlock
	if err := d.fw.up(); err != nil {
		return "", err
	}
	d.writeStatus()
	return "配置已生效", nil
}

func runDaemon() {
	cfg, err := loadSettings(settingsFile())
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	if cfg.Version != appVersion {
		cfg.Version = appVersion
		_ = saveSettings(settingsFile(), cfg)
	}

	logw, err := newRotatingWriter(cfg.logFile(), cfg.LogMaxKB, cfg.LogKeep)
	if err != nil {
		log.Fatalf("日志初始化失败: %v", err)
	}
	log.SetOutput(logw)
	log.SetFlags(log.LstdFlags)
	logf := func(f string, a ...any) { log.Printf(f, a...) }

	st := newState()
	fw := newFirewall(cfg)
	fw.local = detectLocalDNS()
	restoreTCP := tuneTCP(logf)

	res := newResolver(cfg, st, logf)
	dns := newDNSServer(cfg, res, fw, st, logf)
	stopDNS, err := dns.start()
	if err != nil {
		log.Fatalf("DNS 端口 %s 无法监听（可能已有实例在跑）: %v", cfg.DNSListen, err)
	}

	px := newProxy(cfg, st, logf)
	if err := px.start(); err != nil {
		stopDNS()
		log.Fatalf("接管端口 %s 无法监听（可能已有实例在跑）: %v", cfg.TLSListen, err)
	}

	// 必须「先监听后劫持」：规则一旦先落地，而 15353 还没 accept，客户端查询
	// 会直接 connection refused，netd 把网关 DNS 记成 internal error 并在 8~64 个
	// 样本后标记 BROKEN（validity 1800s），此后整机解析本地即失败、一个包都不发。
	if err := fw.up(); err != nil {
		logf("规则安装失败: %v", err)
	}
	if fw.local != "" {
		logf("检测到本地 DNS %s，非谷歌域继续交给它", fw.local)
	}

	d := &daemon{cfg: cfg, logw: logw, st: st, fw: fw, res: res, dns: dns, px: px}

	ctl := &ctlServer{path: controlPath(), statusFn: d.status, reloadFn: d.reload}
	if err := ctl.start(); err != nil {
		logf("控制通道启动失败: %v", err)
	}
	d.ctl = ctl

	stopCh := make(chan struct{})
	stopFn := func() {
		select {
		case stopCh <- struct{}{}:
		default:
		}
	}
	ctl.stopFn = stopFn

	apiAddr := "127.0.0.1:" + defaultAPIPort
	if stopAPI, err := startLocalAPI(apiAddr, st, func() *settings { return d.cfg }, fw.count, res, d.reload, stopFn); err == nil {
		defer stopAPI()
	} else {
		logf("本地接口 %s 启动失败: %v", apiAddr, err)
	}

	_ = os.MkdirAll(filepath.Dir(controlPath()), 0o755)
	_ = os.WriteFile(filepath.Join(filepath.Dir(controlPath()), "gdirect.pid"),
		[]byte(strconv.Itoa(os.Getpid())), 0o644)

	go fw.watchdog(stopCh, logf)

	// 预热谷歌高频域名：首屏不必干等一轮解析。
	res.warm([]string{
		"www.google.com", "www.googleapis.com", "gstatic.com", "google.com",
		"gemini.google.com", "mail.google.com", "accounts.google.com",
		"translate.google.com", "drive.google.com", "docs.google.com",
		"photos.google.com", "play.google.com", "maps.google.com",
		"fonts.googleapis.com",
	})

	tick := time.NewTicker(5 * time.Second)
	go func() {
		for range tick.C {
			d.writeStatus()
		}
	}()
	d.writeStatus()
	logf("已启动 v%s: 谷歌网段 %d, DNS=%s TLS=%s", appVersion, len(googleV4), cfg.DNSListen, cfg.TLSListen)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
	case <-stopCh:
	}

	tick.Stop()
	logf("正在退出，清理规则")
	ctl.close()
	px.stop()
	stopDNS()
	fw.down()
	restoreTCP()

	final := d.status()
	final.Running = false
	final.UptimeSec = 0
	_ = writeJSONAtomic(d.cfg.statusFile(), final)
	logw.Close()
}

func ctlCLI(args []string) {
	if len(args) == 0 {
		fmt.Println("用法: gdirect ctl <status|reload|stop|frag <records> <interval>>")
		os.Exit(2)
	}
	req := ctlRequest{Cmd: args[0]}
	if args[0] == "frag" {
		if len(args) < 3 {
			fmt.Println(`{"ok":false,"error":"参数不足"}`)
			os.Exit(2)
		}
		req.Cmd = "reload"
		req.Rec, _ = strconv.Atoi(args[1])
		req.Iv, _ = strconv.Atoi(args[2])
	}

	resp, err := ctlCall(controlPath(), req)
	if err != nil {
		// 守护进程不在时，status 退回读状态文件，方便脚本无脑调用。
		if args[0] == "status" {
			if st, e := readStatus(defaultStatusPath()); e == nil {
				b, _ := json.Marshal(ctlReply{OK: true, Status: &st})
				fmt.Println(string(b))
				return
			}
		}
		b, _ := json.Marshal(ctlReply{Error: err.Error()})
		fmt.Println(string(b))
		return
	}
	b, _ := json.Marshal(resp)
	fmt.Println(string(b))
}

func rulesCLI(args []string) {
	if len(args) == 0 {
		fmt.Println("用法: gdirect rules <up|down>")
		os.Exit(2)
	}
	cfg, err := loadSettings(settingsFile())
	if err != nil {
		fmt.Println("配置错误:", err)
		os.Exit(1)
	}
	fw := newFirewall(cfg)
	switch args[0] {
	case "up":
		if err := fw.up(); err != nil {
			fmt.Println("失败:", err)
			os.Exit(1)
		}
		fmt.Println("规则已安装，接管条目:", fw.count())
	case "down":
		fw.down()
		fmt.Println("规则已移除")
	default:
		fmt.Println("未知动作")
		os.Exit(2)
	}
}
