// ctl.go 控制面：Unix socket（供 CLI 与脚本调用）+ 只监听回环的本地 HTTP 接口。
// 本模块不带 WebUI 页面，接口只服务于诊断与脚本。
package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type ctlRequest struct {
	Cmd string `json:"cmd"`
	Rec int    `json:"rec,omitempty"`
	Iv  int    `json:"iv,omitempty"`
	On  *bool  `json:"on,omitempty"`
}

type ctlReply struct {
	OK     bool    `json:"ok"`
	Msg    string  `json:"msg,omitempty"`
	Error  string  `json:"error,omitempty"`
	Status *status `json:"status,omitempty"`
}

type ctlServer struct {
	path     string
	ln       net.Listener
	statusFn func() status
	reloadFn func(ctlRequest) (string, error)
	stopFn   func()
}

func (s *ctlServer) start() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	// 残留的 socket 文件会让 bind 失败，启动前先清掉。
	_ = os.Remove(s.path)
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.path, 0o600)
	s.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return nil
}

func (s *ctlServer) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))

	var req ctlRequest
	if err := json.NewDecoder(c).Decode(&req); err != nil {
		_ = json.NewEncoder(c).Encode(ctlReply{Error: "请求解析失败"})
		return
	}
	switch req.Cmd {
	case "status", "":
		st := s.statusFn()
		_ = json.NewEncoder(c).Encode(ctlReply{OK: true, Status: &st})
	case "reload":
		msg, err := s.reloadFn(req)
		if err != nil {
			_ = json.NewEncoder(c).Encode(ctlReply{Error: err.Error()})
			return
		}
		_ = json.NewEncoder(c).Encode(ctlReply{OK: true, Msg: msg})
	case "stop":
		_ = json.NewEncoder(c).Encode(ctlReply{OK: true, Msg: "正在退出"})
		if s.stopFn != nil {
			go s.stopFn()
		}
	default:
		_ = json.NewEncoder(c).Encode(ctlReply{Error: "未知命令: " + req.Cmd})
	}
}

func (s *ctlServer) close() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	_ = os.Remove(s.path)
}

// ctlCall CLI 侧发一条命令。
func ctlCall(path string, req ctlRequest) (ctlReply, error) {
	var out ctlReply
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return out, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(25 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return out, err
	}
	if err := json.NewDecoder(c).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

// ─────────────────────────── 本地 HTTP 接口 ──

func startLocalAPI(addr string, st *state, cfgFn func() *settings, countFn func() int,
	res *resolver, doReload func(ctlRequest) (string, error), doStop func()) (func(), error) {

	mux := http.NewServeMux()

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, st.snapshot(cfgFn(), countFn(), res.nodeName(), res.cacheSize(), true))
	})

	mux.HandleFunc("/api/cmd", func(w http.ResponseWriter, r *http.Request) {
		var req ctlRequest
		switch c := r.URL.Query().Get("c"); c {
		case "stop":
			writeJSON(w, ctlReply{OK: true, Msg: "正在退出"})
			go doStop()
			return
		case "reload":
			req = ctlRequest{Cmd: "reload"}
		case "frag":
			req = ctlRequest{Cmd: "reload"}
			req.Rec, _ = strconv.Atoi(r.URL.Query().Get("rec"))
			req.Iv, _ = strconv.Atoi(r.URL.Query().Get("iv"))
		case "quic", "http":
			on := r.URL.Query().Get("on") == "1"
			if c == "quic" {
				req = ctlRequest{Cmd: "quic:" + onOff(on), On: &on}
			} else {
				req = ctlRequest{Cmd: "http:" + onOff(on), On: &on}
			}
		default:
			writeJSON(w, ctlReply{Error: "未知动作"})
			return
		}
		msg, err := doReload(req)
		if err != nil {
			writeJSON(w, ctlReply{Error: err.Error()})
			return
		}
		writeJSON(w, ctlReply{OK: true, Msg: msg})
	})

	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return func() { _ = srv.Close() }, nil
}

func onOff(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
