# ZTEPlus 动态域名同步（DDNS）

> 本仓库为 [ZTEPlus v2.0.0](https://github.com/MiohalationM/zteplus) 官方独立插件仓库（已标记 `zteplus-plugin` Topic，支持在 ZTEPlus 面板「插件市场」直接搜索、验签与一键安装更新）。

- **一键安装**：打开 ZTEPlus Web 控制台 → **插件中心 → 社区插件市场** → 搜索 `ddns` → 下载并安装
- **手动安装**：前往本仓库 [GitHub Releases](https://github.com/MiohalationM/zteplus-plugin-ddns/releases/latest) 下载 `.rpkg` 安装包（附带官方 Ed25519 公钥 `zteplus-official-plugins.pub`）
- **官方发布者公钥**：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`

---

# 动态域名 DDNS（`ddns`）

ZTEPlus v2 官方轻量多平台动态域名 `.rpkg` 插件。基于纯 Go 标准库实现（零第三方依赖），内置原生风格 Web 控制台（支持亮暗主题与移动端自适应），面向路由器低内存与紧闪存环境设计。

## 核心特性

- **四类同步平台**：
  - **Cloudflare**（API Token、自动按域名匹配 Zone ID、可选橙云代理与根域名覆盖）
  - **阿里云 DNS**（RPC v2015-01-09、`HMAC-SHA1` 规范签名，自动拆分多级后缀如 `.com.cn`）
  - **腾讯云 DNSPod**（API v3、`TC3-HMAC-SHA256` 规范签名）
  - **Webhook**（支持 `GET` / `POST` / `PUT`、自定义请求头/请求体与 `{ip}` / `{domain}` / `{record_type}` / `{ttl}` 占位符）
- **三种 IP 来源**：
  - **路由器网卡直读**：直接读取本机公网 IPv4 或全球单播 IPv6（自动跳过回环、`fe80::`、`fc00::/7`、RFC1918/CGNAT 与 `198.18.0.0/15`）。
  - **IPv6 动态前缀 + 内网设备后缀**：读取当前 `/64` 动态前缀并与内网设备固定后缀（如 `::1a2b:3c4d:5e6f:7890`）拼接，搭配 ZTEPlus 内置「IPv6 动态前缀后缀放行」使用。
  - **公网探测地址**：支持内置默认源或自定义 `http/https` 探测 URL。
- **保存前实时预览**：新增/编辑表单内置「测试获取当前 IP」，保存前即可确认最终写入地址。
- **低磨损与凭据保护**：
  - 凭据仅存 `${RPKG_DATA_DIR}/state.json`（权限 `0600`），GET 接口对密钥和令牌脱敏，编辑时留空保留原凭据。Webhook 更换协议、主机或有效端口时需重新填写请求头，且不跟随跨源重定向；
  - 定时检测在 IP 未变化且状态稳定时**不重写闪存**。首次进入失败状态时写入一次，后续失败计数、时间与报错仅保存在内存中；
  - 每次写入前检查 `/Plugin` 可用空间至少为 2.5 MiB 加上写入预留量（64 KiB 与序列化大小加 16 KiB 取较大值）；
  - 连续失败 2 次后自动退避 15 分钟，手动「立即同步」始终即时执行；
  - 最近 40 条同步记录仅保留在内存，日志与报错自动抹除敏感凭据。
- **接入宿主通知中心（ZTEPlus `v2.0.2+`）**：
  - 自动识别宿主注入的 `RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN` 本机通知通道，无需在插件中重复填写任何推送 Webhook 或密钥；
  - 仅在域名解析 IP 实际变更、首次同步失败或从失败恢复成功时推送消息，正常轮询无变化与连续重复失败不刷屏；运行在旧版宿主上时自动静默降级。

## 目录结构

- `manifest.json`：独立版 RPKG v1.1 清单（兼容 `v2.0.x` 与 `v2.1+`，`host_api: ["notify","summary:write"]`，可选复用 `zteplus-box`）。
- `manifest.shared.json`：精简壳版 `-shared.rpkg` 清单（`min_host_version: "2.1.0"`，强依赖 `zteplus-box`，无内置二进制）。
- `applet/`：导出 `func Main()` 的纯标准库多合一（`zteplus-box` / `zteplus-compact`）applet 包；`cmd/ddns/main.go` 为薄入口。
- `bin/run.sh`：按 `RPKG_DEP_BIN` → `RPKG_BUILTIN_BOX` → `RPKG_SHARED_BOX` → `bin/ddns.xz` 顺序启动，监听 `127.0.0.1:${RPKG_ADMIN_PORT:-9112}`；检测到 `RPKG_HOST_API` / `RPKG_HOST_TOKEN` 时自动非阻塞上报脱敏摘要（绝不包含 Token/密钥）。
- `scripts/sync.sh`：面板快捷动作脚本，支持共享运行时与动态 `RPKG_ADMIN_PORT`，调用内置 `ddns --sync` 触发一次全量同步。
- `pack.sh`：支持独立版（默认）、`--shared` 精简壳版及 `--all` 双变体确定性打包与 Go/Python 双端校验。
- `verify.sh`：离线 `-race` 单测、Shell/JS 语法检查、薄壳保护核验与双变体逐字节一致性核验。

## 本地打包与验证

```sh
# 完整离线验证（单测 + 语法 + 薄壳保护 + 双变体双次打包一致性 + Go/Python 双端校验）
ZTEPLUS_ROOT=/path/to/zteplus bash verify.sh

# 打包独立版 / 精简壳版 / 双变体（可选签名：RPKG_SIGN_KEY 与 RPKG_PUB_KEY）
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh /tmp/ddns-1.1.0-arm64.rpkg
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh --shared /tmp/ddns-1.1.0-arm64-shared.rpkg
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh --all /tmp/out
```

## 安全说明

- 默认仅监听 `127.0.0.1:9112`，经 ZTEPlus 宿主反代（`/api/v1/rpkg-ui/ddns/`）访问，未向局域网暴露额外明文端口。
- 界面严格遵守宿主 CSP（`script-src 'self'`），零外链字体与脚本，零内联脚本。
- 若使用 `actions` 或自定义运维脚本触发同步，也可在本机执行 `scripts/sync.sh`。
