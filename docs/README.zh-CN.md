# LuCI App XRoute (Xray-Core)

[English](../README.md) | [简体中文](README.zh-CN.md) | [فارسی](README.fa.md) | [Русский](README.ru.md) | [Türkmençe](README.tk.md) | [Türkçe](README.tr.md) | [Bahasa Indonesia](README.id.md) | [Tiếng Việt](README.vi.md) | [Беларуская](README.be.md)

一款专为 **Xray-Core 26.x**（`aarch64` / `x86_64`）与 **firewall4 (nftables)** 打造的现代化、轻量级 OpenWrt LuCI 透明代理平台。

---

## 界面预览

| 首页 — 状态仪表盘与节点订阅 | 路由设置 — 三层 DNS 与双引擎分流规则 |
| :---: | :---: |
| ![首页](images/home.png) | ![路由设置](images/routing.png) |

| 访问控制 — 局域网设备分流策略 | 运行日志 — 实时 DNS 日志与一键快捷分流 |
| :---: | :---: |
| ![访问控制](images/control.png) | ![运行日志](images/logs.png) |

---

## 核心特性

- **原生 Xray-Core 26.x 引擎**：支持 VLESS（REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade）、VMess、Trojan、Shadowsocks（AEAD / 2022 / UoT）、Hysteria2、WireGuard、SOCKS5、HTTP(S)，支持多跳链式代理（`dialer_proxy` / 链式组合节点）、TLS 分片（防 DPI）以及多节点负载均衡（`leastPing` / `roundRobin` / `random`）。
- **内核级 nftables 卸载**：独立 `table inet xroute` + TProxy 快速路径 + 统一 `dnsmasq :53` 单入口 DNS 劫持，并在开启 **FakeDNS** 时对直连/未代理设备实施内核级即时 DNAT 绕过（无需等待 DHCP 续租，杜绝 FakeIP 黑洞）。所有国家/地区的 GeoIP 集合（含 `CN`、`IR`、`RU`、`TR`、`TM`、`ID`、`VN`、`BY`）均直接从 `geoip.dat` 解析并缓存到 `tmpfs`，无需额外的 IP 文本列表。
- **三层防污染 DNS 架构**：
  - **直连 DNS（携带 ECS）**：解析国内/直连域名与节点域名（支持自动运营商 WAN DNS 或自定义 DoH/UDP）。
  - **代理 DNS（严格无 ECS）**：解析代理规则域名，避免泄露真实公网 IP。
  - **兜底 DNS（携带 ECS）**：解析未匹配域名，通过切换海外/国内兜底 DNS 无缝在白名单与黑名单模式间切换。
  - 内置 **FakeDNS** 与 **DNS-Guard** 防泄露守护。
- **6 大独立 GeoIP / GeoSite 数据源与标签解析器**：在 **路由设置 → 基础分流设置** 标题栏独立切换并下载 `GeoIP` 与 `GeoSite` 数据源（由后端 `geo_catalog.uc` 统一维护并标注真实解压体积预估）：**XTLS Lite**（`~2.1 MB` / `~7.4 MB`）、**Loyalsoldier Full**（`~15.9 MB` / `~11.3 MB`）、**MetaCubeX Full**（`~15.9 MB` / `~4.2 MB`）、**Chocolate4U Iran Full**（`~15.8 MB` / `~8.3 MB`）、**DustinWin Full**（`~15.9 MB` / `~4.9 MB` 仅中国）、**runetfreedom Russia Full**（`~17.3 MB` / `~90.6 MB`）。切换时自动执行地区强依赖校验：若目标源缺失当前地区核心标签（如中国 `cn`、伊朗 `ir`/`category-ir`、俄罗斯 `ru`/`category-ru` 等），直接禁止切换并提示先切换地区；若仅缺失非核心标签则弹出确认清单。GeoData 规则编辑器内置本地 `.dat` 标签解析器，界面收敛为「已选标签 + 可搜索本地解析标签列表」，高亮不支持的标签并在警告条提供 **「一键清理失效标签」** 按钮。
- **编译型订阅规则 & 专属出口节点（域名编入 GeoData `.dat` · IP 编入内核 NFT）**：路由设置 **「② 订阅规则」** 采用极简一行一规则交互（名称 / 启用 / 直连·代理·拦截·**指定专属节点** / 预览 / 保存并应用），自动解析 Clash / Mihomo（`.list` / `.yaml`）、Surge、Hosts 与纯域名/IP 列表，保存并应用后按 **拦截 > 直连 > 专属节点 > 代理** 优先级自动去重分桶（专属节点按需生成，多条订阅指向同一节点时自动合并为同一个桶，零闲置开销）：
  - **域名规则** → 编译为二进制 Protobuf `/etc/xroute/resources/sub_geosite.dat`（`ext:sub_geosite.dat:sub-{reject,direct,proxy}` 及按需 `sub-node-<id>`），彻底消除内联大数组对 `xray-c.json` 与启动内存的开销。
  - **纯 IPv4/IPv6 网段** → 自动拆离并编译写入内核 nftables 集合（`xroute_sub_{reject,direct,proxy}` 及按需 `xroute_sub_node_<id>` 直送该节点独立 TProxy 端口），预览弹窗支持 **域名 → Xray .dat** 与 **IP / 网段 → 内核 NFT** 分栏搜索查看。
  - 首次安装默认内置 11 条单链接社区热门规则（**一条规则一行、默认全部关闭、均可自由编辑或删除**，删除后升级不会复原）。**订阅规则** 与 **基础分流设置中的 GeoData 源和规则开关** 均采用暂存 + 显式 **「保存并应用」** 按钮，避免频繁切开关触发重复编译与下载浪费 CPU；**底层网络保护**（含默认开启的 **BT / PT 流量直连** 与可选 **STUN / VPN UDP 直连**）保持即时快捷开关。
- **自定义分流规则编辑器**：支持规则调序、Xray 域名前缀（`full:`、`keyword:`、`regexp:`），并可按所选引擎配置 IP、GeoData、端口、传输协议和支持的嗅探协议。已有规则不能更换引擎；应用时可能需要重载。
- **地区预设**提供中国大陆、伊朗、俄罗斯和回国四套分流与 DNS 模板。默认标签适配 XTLS GeoIP Lite 和 GeoSite。切换预设时保留自定义规则和订阅规则。
- **紧凑仪表盘与节点管理**：
  - 实时显示 Xray 状态、内存/版本/DNS-Guard，支持一键启停/重启/清连接、运行模式与地区切换、非阻塞 GeoIP/GeoSite 更新、百度/Google 延迟测试以及代理出口 IP 查询。
  - 支持 Base64 / SIP008 / Clash YAML 订阅、定时自动更新、节点搜索过滤、6 并发 `SO_MARK` 批量 TCPing，以及**零依赖离线二维码生成**（支持单个节点和订阅链接本身扫码分享）。
- **分流与 IP 查询**：查询支持的配置规则及编译订阅数据中的域名/IP 匹配，并可分别检查直连与代理 DNS 的解析结果。查询不会复现真实连接的全部上下文。
- **局域网设备访问控制**：按 MAC/IP 单独设置默认分流、全局代理、直连绕过、阻断或指定专属出口节点，并支持一键绑定 DHCP 静态租约。
- **移动端省电优化**：TProxy 入站与出站默认配置 `tcpKeepAliveIdle: 600`、`tcpKeepAliveInterval: 15`，避免 Go 默认 15 秒 Keep-Alive 探活频繁唤醒息屏手机的 Wi-Fi 射频。
- **非 Root 沙箱安全运行**：通过 OpenWrt `ujail` 以独立低权限用户 `xroute`（`uid:534`）运行 Xray，仅授予最小网络权限（`CAP_NET_ADMIN`、`CAP_NET_BIND_SERVICE`、`CAP_NET_RAW`）。
- **低内存开销与防 OOM 保护**：插件自身常驻仅占用约 **3.6 MB**，`xray-core` 常规代理模式实测约 **45–60 MB**；总内存 `<= 128 MB` 时默认禁用 10 万+ 条 `category-ads-all` 广告规则，运行与校验阶段同步启用 `GOMEMLIMIT=48MiB` + `GOGC=50`（`<= 256 MB` 为 `96MiB` + `75`），并自动采用低内存先停后校+失败回滚重载策略。
- **智能应用与 DNS 守护**。两个界面共用配置后端，根据变更选择热更新、仅重载 Xray 或完整重载。守护尝试恢复直连 DNS，保留代理策略。DNS 历史读取上限为 64 KiB。
- **GL.iNet 4.x 原生 Web UI（可选）**：提供独立单文件 `.sh` 安装脚本，一键集成至 GL.iNet 管理面板（**应用程序 → XRoute**）。
- **内置 9 国语言界面**：默认英文，内置 简体中文、فارسی、Русский、Türkmençe、Türkçe、Bahasa Indonesia、Tiếng Việt、Беларуская。

---

## 环境要求

- OpenWrt 23.05+ / 24.10+ / 25.12+（使用 `firewall4` / `nftables`）
- 依赖包：`xray-core`、`kmod-nft-tproxy`、`kmod-nft-socket`、`ucode-mod-digest`、`unzip`、`jsonfilter`、`ucode-mod-socket`（可选安装 `conntrack` 支持一键清空连接跟踪表）
- 需要运行中的 `dnsmasq`，以及支持 `ip rule` 和 `flock -w` 的工具。安装前请用 `sha256sum` 核对发布页提供的 `SHA256SUMS`。

---

## 安装方法

前往 **Releases** 页面下载最新的 `.apk`（OpenWrt 25.12+）或 `.ipk`（OpenWrt 23.05 / 24.10）安装包并上传至路由器 `/tmp/` 目录。

### OpenWrt 25.12+ (`apk`)

```sh
apk update
apk add xray-core kmod-nft-tproxy kmod-nft-socket ucode-mod-digest ucode-mod-socket jsonfilter unzip
apk add --allow-untrusted /tmp/luci-app-xroute_*.apk
```

### OpenWrt 23.05 / 24.10 (`opkg`)

```sh
opkg update
opkg install xray-core kmod-nft-tproxy kmod-nft-socket ucode-mod-digest ucode-mod-socket jsonfilter unzip
opkg install /tmp/luci-app-xroute_*.ipk
```

安装完成后刷新浏览器，进入 **服务 → XRoute**。

### GL.iNet 4.x 原生 Web UI（可选）

先安装当前版本的 `luci-app-xroute` `.apk` 或 `.ipk` 主包，以提供 XRoute 后端及其 OpenWrt 运行依赖。GL.iNet 原生界面通过设备自己的 RPC 调用 `xroute` ubus 服务，与 LuCI 共用配置和后端；可以不安装 LuCI Web，或在保留 XRoute 主包的情况下通过 GL.iNet 管理面板移除 LuCI Web。随后从 **Releases** 下载 `xroute-glinet-ui_*.sh` 离线执行：

```sh
sh /tmp/xroute-glinet-ui_*.sh
```

或直接在线一键安装：

```sh
curl -fsSL https://raw.githubusercontent.com/dazhn/xroute/main/glinet/install.sh | sh
```

刷新 GL.iNet 管理面板，进入 **应用程序 → XRoute**。如需卸载：

```sh
sh /tmp/xroute-glinet-ui_*.sh uninstall
```

---

## 快速上手

1. **添加节点或订阅**
   - 进入 **首页 → 节点与订阅 → 订阅设置**，填入订阅链接，点击 **保存当前设置** 后再点击 **更新订阅**。
   - 也可以在 **默认节点** 标签页点击 **导入分享链接**（支持 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`socks5://`、`http(s)://`）。
   - 在节点列表中点击 **启用**（或在 **负载均衡** 中多选节点开启负载均衡）。

2. **启动并下载 GeoData**
   - 新安装默认关闭服务。配置节点并首次启用后使用**全局模式**，下载数据不会自动切换到分流。
   - 首页分别点击 **GeoIP** 和 **GeoSite** 的更新按钮。首次下载默认使用 **XTLS Lite**（GeoIP Lite 和标准 GeoSite）。升级保留已选数据源。
   - 两个文件就绪后，切换到分流模式并选择中国大陆、伊朗、俄罗斯或回国，点击应用并确认预设。
   - 首页自动检查插件与 Xray 内核的最新正式版。点击对应的**更新**即可下载、校验和安装。插件会同步更新已安装的 GL.iNet 界面。内核安装至 /usr/libexec/xroute/xray，保留系统内核。运行中更新内核会短暂重载服务。

3. **自定义分流、订阅规则与 DNS（可选）**
   - 进入 **路由设置** 可调整直连 / 代理 / 兜底 DNS、开启 **FakeDNS**、暂存内置 **订阅规则**的修改（默认关闭），或在分流规则表中新增自定义域名/IP 规则。
   - 页面顶部的 **分流与 IP 查询** 可随时验证网址命中规则并对比直连/代理 DNS 解析结果。

4. **局域网设备分流（可选）**
   - 进入 **访问控制** 可按设备 MAC/IP 设置直连绕过、全局代理、阻断或指定独立出口节点。

订阅规则修改先暂存在页面中。**保存并应用**会下载没有缓存的已启用规则并编译；**全部更新**会重新下载后编译。保存或编译成功并不保证后台重载已经完成。

---

## 交互架构与运行行为

从 LuCI、GL.iNet 的页面操作追踪到 UCI、Xray、nftables 和 DNS，请参阅 [交互逻辑与插件架构](interaction-architecture.zh-CN.md)。文档包含[保存与重载流程](interaction-architecture.zh-CN.md#apply)、[分流优先级](interaction-architecture.zh-CN.md#traffic)、[按症状排查](interaction-architecture.zh-CN.md#fixes)及[只读核对](interaction-architecture.zh-CN.md#tests)。

## 开源协议

[GPL-2.0-only](../LICENSE)
