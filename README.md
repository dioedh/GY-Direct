# Google Accelerator

谷歌系流量定向加速 Root 模块（Magisk / KernelSU）。

模块 id：`googledirect`｜作者：Delete&｜适配 Android arm64

---

## 它是用来干什么的

让你手机在国内网络环境下**正常访问谷歌**。

不装它：谷歌搜索打不开、网页图片加载不出来、Gmail / Play 商店 / Drive / Gemini 都用不了。
装上它：这些能正常用，而微信、抖音、淘宝等国内应用完全不受影响，也不会因为它变慢。

**只接管谷歌，其余流量一律直连**——不建 TUN、不改路由、不做全局代理、不是 VPN，也不会隐藏你的真实 IP。

---

## 主要功能

- **谷歌专属接管**：24 条谷歌 IPv4 网段（含 `8.8.8.8` / `8.8.4.4`），加上 DNS 下发过的地址做精确接管，别家流量零干扰
- **加密 DNS 解析**：本地 `15353` 端口接过系统 53 的查询，谷歌域走 DoH 直连解析（阿里 / DNSPod / IIJ / Cloudflare 四路），拿到未被污染的地址；非谷歌域转发给国内 DoH
- **TLS 分片透传**：把 ClientHello 切成 8 段、间隔 20 ms 错位发出，绕过按 SNI 名称做的阻断
- **自适应出口池**：按握手 RTT 排序优选，假活出口（只回 ServerHello 不给数据）立即摘除并冷却，坏 IP 到期自动回收
- **QUIC 阻断**：直接拒绝 UDP 443，逼谷歌流量回到 TCP，避免走容易被限速的 QUIC
- **IPv6 兜底**：IPv6 侧 53 端口统一拒绝，防止应用绕过 IPv4 解析链路
- **三层自愈**：`service.sh`（监督）+ `guard.sh`（哨兵）+ 外层 boot 脚本互相监控，被杀能自恢复，开机 30 秒内自动就位
- **可与广告拦截串联**：mosdns 在 53 端口做广告拦截，干净流量转给本模块解析，两者共存不冲突
- **内核调优**：启动切 BBR、TCP 收发放大到 4 MB，退出时逐项还原
- **日志限容**：主日志与守护日志都设上限自动轮转，不会写满存储

---

## 支持范围

接管域名：

```
google.com  google.com.hk  googleapis.com  gstatic.com  googleusercontent.com
googlevideo.com  gvt1.com  gvt2.com  ggpht.com  google-analytics.com
googletagmanager.com  googleadservices.com  googlesyndication.com
googlemail.com  gmail.com  withgoogle.com  recaptcha.net  blogspot.com  blogger.com
```

IPv4 网段 24 条，覆盖 `142.250.0.0/15`、`142.251.0.0/16`、`172.217.0.0/16`、`216.58.0.0/16`、
`64.233.160.0/19`、`74.125.0.0/16`、`108.177.0.0/17`、`173.194.0.0/16`、
`209.85.128.0/17`、`216.239.32.0/19` 等。

---

## 安装

1. 下载 Releases 里的 `Google-Accelerator-vX.Y.Z.zip`
2. Magisk / KernelSU 管理器「从本地安装」，或命令行：

```sh
magisk --install-module /sdcard/Google-Accelerator-vX.Y.Z.zip
```

3. 重启手机。模块安装到 `/data/adb/modules/googledirect/`，运行数据在 `/data/adb/googledirect/`。

> 不要同时保留旧 id（如 `gsnishaper`）的同源模块，两者监听同一端口会互抢 `15353`。

---

## 端口与路径

| 用途 | 地址 |
|---|---|
| DNS | `127.0.0.1:15353`（UDP + TCP） |
| TLS 接管 | `127.0.0.1:18081` |
| 状态 API | `127.0.0.1:18082` |
| 运行状态 | `/data/adb/googledirect/run/status.json` |
| 运行日志 | `/data/adb/googledirect/log/gdirect.log` |

---

## 工作原理

```
应用 → [iptables nat: GSNI_NAT] → 本地 15353(DNS) / 18081(TLS)
                                        │
                    ┌───────────────────┴───────────────────┐
                    │                                       │
              DoH 解析谷歌域                        TLS 分片透传
           （非谷歌域转发国内）              （出口池 + RTT 排序 + 假活摘除）
```

---

## 从源码编译

依赖 Go 1.27+，交叉编译到 Android arm64：

```sh
cd src
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o ../mod/bin/gdirect .
```

`snishaper-core` 已随仓库放在 `third_party/`，`go.mod` 用 `replace` 指向本地路径，无需联网。

---

## 说明

模块只做流量路径改写，不代理、不上传、不收集任何数据。所有运行数据都在 `/data/adb/googledirect/`，卸载即清除。
