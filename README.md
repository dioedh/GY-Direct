# Google Accelerator

谷歌系流量定向加速 Root 模块（Magisk / KernelSU）

模块 id：`googledirect`｜作者：Delete&｜适配 Android arm64

---

## 这是什么

**1. 作用**

在手机本地开一条处理谷歌流量的通道，让国内网络下的谷歌系服务能正常打开。

**2. 适用范围**

只管谷歌自家域名，包括谷歌搜索（google.com / google.com.hk）、Gmail、Google Drive、Docs、Photos、Maps、Play 商店、Gemini、Google 账号登录，以及这些服务背后的静态资源（gstatic、googleusercontent、reCAPTCHA、Blogger 等）。

**3. 不做全局代理**

只在本地改写路由规则，把谷歌那 24 个 IP 段引到本机处理，其他应用的流量完全不动、按原路直连。因此微信、淘宝、抖音这类国内应用不会变慢，也不会被牵着走代理。

**4. 做不到的**

它不是翻墙工具：不代理、不建隧道、不隐藏真实 IP，Twitter、Telegram、Instagram、Wikipedia 这类非谷歌服务完全帮不上；YouTube 主域（youtube.com）不在范围内，只可能命中部分视频 CDN，不保证完整可用；若运营商把谷歌 IP 段整段封锁，它也无能为力。

**5. 需要不定期更新**

运营商封锁方式、谷歌 IP 段、可用 DoH 节点都在变，模块内部的网段表和 DoH 列表会过期。线路侧改了规则，旧版本可能从"能连"变成"连不上"或"变慢"，这不是程序出错，而是需要更新模块。它不是一次装完就永久有效的东西。

---

## 主要功能

- **谷歌专属接管**：24 条谷歌 IPv4 网段（含 `8.8.8.8` / `8.8.4.4`），加上 DNS 下发过的地址做精确接管
- **加密 DNS 解析**：本地 `15353` 接过系统 53 端口，谷歌域走 DoH（阿里 / DNSPod / IIJ / Cloudflare），非谷歌域转发国内 DoH
- **TLS 分片**：ClientHello 切 8 段、间隔 20 ms 错位发出，绕过按 SNI 名称的阻断
- **自适应出口池**：按握手 RTT 排序优选，假活出口（只回 ServerHello 不给数据）摘除并冷却
- **QUIC 阻断**：拒绝 UDP 443，逼谷歌流量回 TCP
- **IPv6 拦截**：IPv6 侧统一拒绝 53 端口，防止应用绕开主链路
- **三层自愈**：监督进程 + 哨兵 + 开机脚本互相监控，被杀能自恢复，开机 30 秒内自动就位
- **可与广告拦截串联**：mosdns 在 53 端口拦广告，干净流量转给本模块，共存不冲突
- **内核调优**：启动切 BBR、TCP 收发放大到 4 MB，停用时逐项还原
- **日志限容**：主日志与守护日志都设上限自动轮转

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

3. 重启手机。安装位置 `/data/adb/modules/googledirect/`，运行数据在 `/data/adb/googledirect/`。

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
