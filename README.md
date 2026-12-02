# Google Accelerator

谷歌系流量定向加速 Root 模块（Magisk / KernelSU）。

只接管谷歌，不动别家：不建 TUN、不改路由、不做全局代理，其余流量全部直连。

当前版本：**v1.2.2**（versionCode 122）｜模块 id：`googledirect`｜作者：Delete&

---

## 一句话说明

在手机上把谷歌系域名的 DNS 与 TLS 连接收进本地处理，用**加密 DNS**拿到可用地址、用**TLS 分片**绕过 SNI 阻断、用**自适应出口池**挑最快的线路，全程不碰其它应用的流量。

---

## 特性

- **只接管谷歌**：24 条 IPv4 网段，加上 DNS 下发过的地址做精确接管；YouTube、OpenAI 等其它域名一律不参与
- **本地 TLS 分片透传**：ClientHello 按 2 / 4 / 8 段错位发送，段间隔 20–50 ms，多种组合并发竞速，同一 IP 不重复用同一策略
- **加密 DNS（DoH）**：53 端口在本地被接管，谷歌域走 DoH 直连，非谷歌域双节点并行取最快
- **出口池自适应**：按握手 RTT 升序排序，假活出口（只回 ServerHello、不给数据）立刻摘池并进入冷却期
- **自动自愈**：接管跳转被其它模块挤掉只补一条、规则链残缺才全量重建（2 秒巡检）；`route_localnet` 被重置自动恢复
- **内核调优**：启动切换 BBR、放大 TCP 收发缓冲到 4 MB，退出时逐项还原
- **不建 TUN、不改路由、默认不带 WebUI**

---

## 支持范围

接管域名（DNS 层直接应答 / 转发）包括：

```
google.com  google.com.hk  googleapis.com  gstatic.com  googleusercontent.com
googlevideo.com  gvt1.com  gvt2.com  ggpht.com  google-analytics.com
googletagmanager.com  googleadservices.com  googlesyndication.com
googlemail.com  gmail.com  withgoogle.com  recaptcha.net  blogspot.com  blogger.com
```

IPv4 网段 24 条，覆盖 `142.250.0.0/15`、`172.217.0.0/16`、`142.251.0.0/16`、`216.58.0.0/16`、`64.233.160.0/19`、`74.125.0.0/16`、`108.177.0.0/17`、`173.194.0.0/16`、`209.85.128.0/17`、`216.239.32.0/19` 等。

---

## 安装

1. 下载 Releases 里的 `Google-Accelerator-vX.Y.Z.zip`
2. Magisk / KernelSU 管理器里「从本地安装」，或命令行：

```sh
magisk --install-module /sdcard/Google-Accelerator-vX.Y.Z.zip
```

3. 重启手机（或重新执行 `service.sh` 热加载）

模块 id 为 `googledirect`，安装位置 `/data/adb/modules/googledirect/`，运行数据在 `/data/adb/googledirect/`。

> 同一台机器上**不要**同时保留旧 id（如 `gsnishaper`）的同源模块，两者监听同一端口会互相抢 `15353`，表现为进程在跑但不通。

---

## 配置

运行配置读取 `/data/adb/googledirect/config.json`：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `version` | `1.2.2` | 当前版本号 |
| `dns_listen` | `127.0.0.1:15353` | 本地 DNS 监听（UDP + TCP） |
| `tls_listen` | `127.0.0.1:18081` | 本地 TLS 接管口 |
| `status_path` | `/data/adb/googledirect/run/status.json` | 运行状态输出 |
| `log_path` | `.../log/gdirect.log` | 运行日志 |
| `log_max_kb` | `512` | 单个日志上限，超限截断 |
| `log_keep` | `2` | 日志保留份数，超出轮转 |
| `quic_block` | `true` | 拦 UDP 443，逼应用走 TCP，否则分片无从生效 |
| `http_redirect` | `true` | 80 端口同样接管 |
| `max_tracked_ip` | `512` | 动态接管地址上限，超出淘汰最旧 |
| `doh` | 见文件 | DoH 节点列表（IP + SNI） |

改完重启模块生效。

---

## 工作原理

```
应用 → [iptables nat: GSNI_NAT] → 本地 15353(DNS) / 18081(TLS)
                                        │
                    ┌───────────────────┴───────────────────┐
                    │                                       │
              DoH 解析谷歌域                        TLS 分片透传
           （非谷歌域并行双节点）               （出口池 + RTT 排序 + 假活摘除）
```

规则顺序（`GSNI_NAT` 链内，顺序不可调换）：

1. `udp/tcp 53 → REDIRECT 15353`（必须排在 uid0 豁免之前，否则系统解析器绕过）
2. `-d 127.0.0.0/8 RETURN`（本地回环放行）
3. `-m owner --uid-owner 0 RETURN`（守护进程自身出站豁免）
4. 各谷歌网段 80/443 → `REDIRECT 18081`

**不要用 `SO_MARK` 做自我豁免**：Android 用 fwmark 做选路，自定 mark 会把出口包送进无路由表，表现为 TLS 5 毫秒被 RST。

---

## 端口与路径

| 用途 | 地址 |
|---|---|
| DNS | `127.0.0.1:15353`（UDP + TCP） |
| TLS 接管 | `127.0.0.1:18081` |
| 状态 API | `127.0.0.1:18082` |
| 控制 socket | `/data/adb/googledirect/run/control.sock` |
| 运行状态 | `/data/adb/googledirect/run/status.json` |
| 运行日志 | `/data/adb/googledirect/log/gdirect.log` |

---

## 从源码编译

依赖 Go 1.27+，交叉编译到 Android arm64：

```sh
cd src
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o ../mod/bin/gdirect .
```

依赖 `snishaper-core` 已随仓库放在 `third_party/`，`go.mod` 用 `replace` 指向本地路径，无需联网拉取。

打包：

```sh
cd mod && zip -r ../Google-Accelerator-v1.2.2.zip . -x '*.DS_Store'
```

---

## 排障

| 现象 | 检查 |
|---|---|
| 全部超时，`ping` 通但 443 不通 | 线路侧封锁 443，非模块问题；模块日志会显示所有出口 `dial i/o timeout` |
| 进程在跑但完全不通 | 端口被占用：`netstat -lnup \| grep 15353`，确认没有旧 id 模块并存 |
| 只有个别域名慢 | 大页面受单流带宽限制，属链路问题 |
| 规则链只剩 4 条 | 老版本缺陷（重建时登记表未重置），v1.2.0 起已修 |
| 解析失败、一个包都不发 | netd 把 DNS 记成 BROKEN，`svc wifi disable && svc wifi enable` 重连一次即可 |

---

## 版本

- **v1.2.2** 放宽出口判定窗口（首包 2.5 s、续读 700 ms、假活 3 s），适配高 RTT 线路；模块描述改为中文
- **v1.2.1** 模块描述本地化，使用说明版本同步
- **v1.2.0** 修复规则链重建时登记表未重置导致链退化成 4 条的缺陷；自愈改为分层（补跳转 / 全量重建）并收紧到 2 秒；iptables 增加 `-w 3` 锁等待
- **v1.1.9** 出口池按握手 RTT 排序，预热域名扩到 14 个
- **v1.1.7** 引入 BBR 与 TCP 缓冲放大
- **v1.1.5–v1.1.6** 修复启动顺序、假活出口、DNS 环回三项根因

---

## 说明

模块只做流量路径改写，不代理、不上传、不收集任何数据。所有运行数据都在 `/data/adb/googledirect/` 本地目录，卸载即清除。
