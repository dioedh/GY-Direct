package main

// webui.go：给 KSU WebUI 页面用的本地接口。
//
// 背景：KernelSU 的 WebUI 页面靠宿主注入的 ksu.exec 执行命令。Magisk 上没有
// KernelSU 后端时（例如用 io.github.a13e300.ksuwebui 这类独立容器打开），
// ksu 对象根本不存在，页面按钮会全部失效。这里让守护进程自己在回环地址上
// 开一个只读/白名单的小接口，页面优先走 HTTP，ksu 仅作回退。

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const webAPIAddr = "127.0.0.1:18082"

type apiResp struct {
	Errno int    `json:"errno"`
	Out   string `json:"out"`
	Err   string `json:"err"`
}

func cors(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "*")
}

func writeAPI(w http.ResponseWriter, r apiResp) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r)
}

// allowCmd 只放行 WebUI 上真实存在的动作，避免变成任意命令执行入口。
func allowCmd(c string) ([]string, bool) {
	f := strings.Fields(c)
	switch {
	case len(f) == 1 && (f[0] == "start" || f[0] == "stop" || f[0] == "restart" ||
		f[0] == "reload" || f[0] == "status" || f[0] == "test" || f[0] == "version"):
		return f, true
	case len(f) == 3 && f[0] == "frag":
		return f, true
	case len(f) == 4 && f[0] == "cfg" && f[1] == "set":
		return f, true
	}
	return nil, false
}

func startWebAPI(logf func(string, ...any)) (func(), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctlSh := filepath.Join(filepath.Dir(exe), "ctl.sh")

	statusPath := defaultConfig().StatusPath
	if c, e := loadConfig(cfgFile()); e == nil && c.StatusPath != "" {
		statusPath = c.StatusPath
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		b, err := os.ReadFile(statusPath)
		if err != nil || len(b) == 0 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"running":false}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/api/cmd", func(w http.ResponseWriter, r *http.Request) {
		cors(w)
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		c := strings.TrimSpace(r.URL.Query().Get("c"))
		args, ok := allowCmd(c)
		if !ok {
			writeAPI(w, apiResp{Errno: 1, Err: "命令不允许: " + c})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", append([]string{ctlSh}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			writeAPI(w, apiResp{Errno: 1, Out: string(out), Err: err.Error()})
			return
		}
		writeAPI(w, apiResp{Out: string(out)})
	})

	// 同源页面：浏览器直接打开 http://127.0.0.1:18082/ 即可用，不依赖任何
	// WebUI 宿主是否注入 ksu。页面与接口同源，跨域头只是给 file:// 场景兜底。
	pagePath := filepath.Join(filepath.Dir(exe), "..", "webroot", "index.html")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(pagePath)
		if err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("页面文件缺失: " + err.Error()))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
	})

	ln, err := net.Listen("tcp", webAPIAddr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	logf("WebUI 本地接口已监听 %s", webAPIAddr)
	return func() { _ = srv.Close() }, nil
}
