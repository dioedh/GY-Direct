# 谷歌畅行 / gsnishaper

面向 Root（Magisk / KernelSU）的**谷歌与 YouTube 定向加速**模块。

只接管谷歌与 YouTube 相关域名和网段，其余流量全部直连；不建立 TUN、不改路由表、不做全局代理。

## 工作方式

- **DNS 层**：接管 53 端口，谷歌/YouTube 域名走加密 DNS（DoH）解析，结果经本机实测优选；非谷歌查询原样回交本机 DNS。
- **连接层**：被接管目标的 443 流量由本地透明代理接收，ClientHello 按 snishaper-core 的 TLS 分片算法拆分发送，规避基于 SNI 的阻断。
- **选路**：对多个候选 IP 并行完成「TCP 连接 + 分片握手 + 首字节响应」，取最先真正握手成功的一条；全败自动切换分片策略。
- **自维护**：定时校验 `OUTPUT` 跳转是否仍在首位、`route_localnet` 是否被系统重置，异常即修。

## 目录

```
src/                        守护进程源码（Go）
third_party/snishaper-core/ TLS 分片核心库（AGPL-3.0，上游 SnishaperTeam/snishaper-core）
mod/                        模块打包内容（脚本、WebUI、module.prop）
```

## 构建

```sh
cd src
GOTOOLCHAIN=auto CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "-s -w" -o ../mod/bin/gsnishaper .
```

`mod/` 目录打成 zip 即为可刷入的模块包。

## 说明

- 本仓库为**私有自用备份**，不对外分发、不提供下载、不提供代装。
- 核心库版权归 SnishaperTeam，遵循 AGPL-3.0；本仓库整体按 AGPL-3.0 处理。
- 作者：Delete&

## 模块包

`dist/` 目录存放可直接刷入的模块 zip，与源码同版本号。当前最新：`google-changxing-v0.1.35.zip`。

SHA-256：
```
a18d764c85d5fc39b288ec62ad02828ffa6e8ac5e10c7cfc00604f38eba3fce0
```
