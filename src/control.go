// control.go: 本地控制通道（unix socket），只允许 root 访问；WebUI 通过 ctl 子命令读写。
package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"time"
)

type ctlReq struct {
	Cmd     string      `json:"cmd"`
	Frag    *FragConfig `json:"frag,omitempty"`
	QUIC    *bool       `json:"quic,omitempty"`
	HTTP    *bool       `json:"http,omitempty"`
}

type ctlResp struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Status *Status `json:"status,omitempty"`
	Msg    string `json:"msg,omitempty"`
}

type ctlServer struct {
	path     string
	ln       net.Listener
	statusFn func() Status
	reloadFn func(ctlReq) (string, error)
	stopFn   func()
}

func (c *ctlServer) start() error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	_ = os.Remove(c.path)
	ln, err := net.Listen("unix", c.path)
	if err != nil {
		return err
	}
	if err := os.Chmod(c.path, 0o600); err != nil {
		ln.Close()
		return err
	}
	c.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.serve(conn)
		}
	}()
	return nil
}

func (c *ctlServer) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var req ctlReq
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(ctlResp{OK: false, Error: err.Error()})
		return
	}
	var resp ctlResp
	switch req.Cmd {
	case "status":
		s := c.statusFn()
		resp = ctlResp{OK: true, Status: &s}
	case "reload":
		msg, err := c.reloadFn(req)
		if err != nil {
			resp = ctlResp{OK: false, Error: err.Error()}
		} else {
			resp = ctlResp{OK: true, Msg: msg}
		}
	case "stop":
		_ = json.NewEncoder(conn).Encode(ctlResp{OK: true, Msg: "stopping"})
		if c.stopFn != nil {
			go c.stopFn()
		}
		return
	default:
		resp = ctlResp{OK: false, Error: "unknown cmd: " + req.Cmd}
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (c *ctlServer) close() {
	if c.ln != nil {
		_ = c.ln.Close()
	}
	_ = os.Remove(c.path)
}

// ctlCall 供 CLI 子命令使用。
func ctlCall(path string, req ctlReq) (ctlResp, error) {
	var out ctlResp
	conn, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return out, err
	}
	err = json.NewDecoder(bufio.NewReader(conn)).Decode(&out)
	return out, err
}
