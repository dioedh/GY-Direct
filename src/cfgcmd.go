// cfgcmd.go: 供 WebUI 修改配置的最小命令行接口（避免前端直接改 JSON 出错）。
package main

import (
	"fmt"
	"os"
	"strconv"
)

func cfgCLI(args []string) {
	cfg, err := loadConfig(cfgFile())
	if err != nil {
		fmt.Printf("{\"ok\":false,\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
	if len(args) < 1 {
		fmt.Println(`{"ok":false,"error":"用法: cfg get|set <key> [value]"}`)
		os.Exit(2)
	}
	if args[0] == "get" {
		printKey(cfg, args[1])
		return
	}
	if args[0] != "set" || len(args) < 3 {
		fmt.Println(`{"ok":false,"error":"用法: cfg set <key> <value>"}`)
		os.Exit(2)
	}
	key, val := args[1], args[2]
	if err := setKey(cfg, key, val); err != nil {
		fmt.Printf("{\"ok\":false,\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
	cfg.normalize()
	if err := saveConfig(cfgFile(), cfg); err != nil {
		fmt.Printf("{\"ok\":false,\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
	cfgMu.Lock()
	curCfg = cfg
	cfgMu.Unlock()
	fmt.Println(`{"ok":true,"msg":"已保存"}`)
}

// printKey 必须与 setKey 的键集合一一对应：
// 以前只认 version/upstream，WebUI 想读 quic_block、http_redirect 都返回「未知键」。
func printKey(c *Config, key string) {
	switch key {
	case "version":
		fmt.Printf("{\"ok\":true,\"value\":%q}\n", c.Version)
	case "upstream":
		fmt.Printf("{\"ok\":true,\"value\":{\"enabled\":%t,\"type\":%q,\"addr\":%q,\"username\":%q}}\n",
			c.Upstream.Enabled, c.Upstream.Type, c.Upstream.Addr, c.Upstream.Username)
	case "upstream.enabled":
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.Upstream.Enabled)
	case "upstream.type":
		fmt.Printf("{\"ok\":true,\"value\":%q}\n", c.Upstream.Type)
	case "upstream.addr":
		fmt.Printf("{\"ok\":true,\"value\":%q}\n", c.Upstream.Addr)
	case "upstream.username":
		fmt.Printf("{\"ok\":true,\"value\":%q}\n", c.Upstream.Username)
	case "upstream.password":
		// 口令不回显，只报是否已设置
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.Upstream.Password != "")
	case "fragment.records":
		fmt.Printf("{\"ok\":true,\"value\":%d}\n", c.Fragment.Records)
	case "fragment.interval_ms":
		fmt.Printf("{\"ok\":true,\"value\":%d}\n", c.Fragment.IntervalMs)
	case "fragment.mod_minor_ver":
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.Fragment.ModMinorVer)
	case "fragment.header_split":
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.Fragment.HeaderSplit)
	case "quic_block":
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.QUICBlock)
	case "http_redirect":
		fmt.Printf("{\"ok\":true,\"value\":%t}\n", c.HTTPRedirect)
	case "fragment":
		fmt.Printf("{\"ok\":true,\"value\":{\"records\":%d,\"interval_ms\":%d,\"mod_minor_ver\":%t,\"header_split\":%t}}\n",
			c.Fragment.Records, c.Fragment.IntervalMs, c.Fragment.ModMinorVer, c.Fragment.HeaderSplit)
	default:
		fmt.Println(`{"ok":false,"error":"未知键"}`)
	}
}

func setKey(c *Config, key, val string) error {
	b := func() bool { return val == "1" || val == "true" || val == "on" }
	n := func() (int, error) { return strconv.Atoi(val) }
	switch key {
	case "fragment.records":
		v, err := n()
		if err != nil || v < 1 || v > 8 {
			return fmt.Errorf("records 需在 1-8")
		}
		c.Fragment.Records = v
	case "fragment.interval_ms":
		v, err := n()
		if err != nil || v < 0 || v > 500 {
			return fmt.Errorf("interval_ms 需在 0-500")
		}
		c.Fragment.IntervalMs = v
	case "fragment.mod_minor_ver":
		c.Fragment.ModMinorVer = b()
	case "fragment.header_split":
		c.Fragment.HeaderSplit = b()
	case "quic_block":
		c.QUICBlock = b()
	case "http_redirect":
		c.HTTPRedirect = b()
	case "upstream.enabled":
		c.Upstream.Enabled = b()
	case "upstream.type":
		if val != "socks5" && val != "http" {
			return fmt.Errorf("type 只支持 socks5 / http")
		}
		c.Upstream.Type = val
	case "upstream.addr":
		c.Upstream.Addr = val
	case "upstream.username":
		c.Upstream.Username = val
	case "upstream.password":
		c.Upstream.Password = val
	default:
		return fmt.Errorf("未知键: %s", key)
	}
	return nil
}
