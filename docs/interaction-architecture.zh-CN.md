# XRoute 工作流与交互架构

XRoute 延续 HomeProxy-Xray 的透明代理功能。服务、UCI 配置和防火墙表均使用 xroute 这个名称。本文按使用时的决策顺序说明控制面和实际流量。相对链接指向源码，绝对路径位于路由器。

[功能入口](#features) · [首次启用](#start) · [保存与生效](#apply) · [DNS](#dns) · [分流优先级](#traffic) · [UDP 443](#quic) · [设备和 IPv6](#devices) · [守护与日志](#guard) · [更新](#updates) · [排查](#fixes)

<a id="features"></a>
## 1. 功能入口与数据归属

| 我要做什么 | 从哪里操作 | 结果在哪里 |
|---|---|---|
| 控制代理 | 首页启停、重载、清连接，查看内存、内核和 DNS Guard | runtime_status、procd 和日志。清连接依赖 conntrack，会影响现有会话 |
| 管理服务器 | 手动添加、导入分享链接、订阅、编辑、复制、二维码和删除 | UCI 的 node 和订阅来源，运行配置的 outbounds |
| 选择出口 | 主节点、节点池、最低延迟、轮询、随机、链式代理 | routing.balancers、observatory 和出站引用 |
| 检查连通性 | 首页百度、Google、出口 IP 三项分别操作 | 打开首页自动测两站，保留 30 秒。点击立即重测，旧请求不覆盖新结果。数值是 HTTP 请求总耗时，单位为毫秒 |
| 决定接管范围 | 首页选择全局或分流，访问控制选择接口和设备 | mode_status、运行计划、NFT 入口和设备入站 |
| 管理分流 | 自定义、订阅、基础分流设置，搜索规则、查询域名或 IP、调整顺序 | NFT 处理地址和传输层，Xray 再处理收到的连接。页面分组不能代表跨引擎执行顺序 |
| 控制解析 | 三组 DNS、静态 Hosts、FakeDNS、ECS、缓存、代理 IPv6、规则 DNS | dns.hosts、dns.servers、DNS 出口路由和日志分类 |
| 维护地区库 | GeoIP、GeoSite 分别换源、更新、检查和清理标签 | resources 目录和 geodata_tags。清理失效标签会改变规则范围 |
| 管理设备 | 添加设备、切换策略、指定节点、DHCP 绑定 | control、lan_host 和系统 DHCP。改变绑定后需等设备获取相应地址 |
| 排查访问问题 | 日志页查看插件、内核、DNS，搜索、分类、清空或快捷分流 | 运行日志和快捷自定义规则 |
| 更新软件 | 首页插件和 Xray 内核分别显示版本和操作 | check_updates、install_update、software_status |

### 两个界面如何共用后端

- LuCI 的[首页](../htdocs/luci-static/resources/view/xroute/home.js)、[分流](../htdocs/luci-static/resources/view/xroute/routing.js)、[访问控制](../htdocs/luci-static/resources/view/xroute/control.js)、[日志](../htdocs/luci-static/resources/view/xroute/logs.js) 通过[公共组件](../htdocs/luci-static/resources/xroute_ui.js)调用 luci.xroute，部分表单使用 LuCI UCI 接口。[ACL](../root/usr/share/rpcd/acl.d/luci-app-xroute.json) 区分读写。
- [GL.iNet 页面](../glinet/gl-sdk4-ui-xroute.common.js) 经[白名单](../glinet/validator.lua)和 [Lua 桥](../glinet/rpc_xroute.lua) 调用 xroute。首次读取全部配置，之后首页和日志页分别轮询。尚未提交的表单草稿只在当前页面有效。
- 两个 ubus 对象由 [RPC 后端](../root/usr/share/rpcd/ucode/luci.xroute) 提供。共享字段校验、设备冲突检查、节点引用和配置读写见 [rpc_config.uc](../root/etc/xroute/scripts/rpc_config.uc)。新增操作要同时检查两端的参数、权限、错误处理和刷新时机。

<a id="start"></a>
## 2. 从安装到第一次分流

1. 按[安装说明](README.zh-CN.md)安装固件对应的 APK 或 IPK。GL.iNet 原生界面需另装同版界面包。两端使用同一份 /etc/config/xroute。
2. [出厂配置](../root/etc/config/xroute) 默认关闭服务。导入并选择节点，首次启用为全局模式。打开管理页面本身不会接管网络。
3. 分别下载 GeoIP 和 GeoSite。默认 XTLS Lite 组合使用 geoip-lite.dat.gz 和 geosite.dat.gz。也可选 Loyalsoldier、MetaCubeX、Chocolate4U、DustinWin、runetfreedom。可用标签以本机文件解析结果为准。
4. 下载完成后明确选择的全局模式继续保留。切换到分流、选择地区并确认预设。缺库时检查系统备用目录 /usr/share/xray，仍缺任一文件时强制使用全局模式。旧配置在缺库解除且未明确选择全局、预设为空、标签齐备时，才可能按语言或时区自动选择。
5. 切回同一地区可复用原规则。重建模板会重新设置 DNS 服务器、域名策略、FakeDNS 域名和预设规则。自定义规则和订阅保留。先区分模式切换与模板重建，避免覆盖手工改过的 DNS。

| 模板 | 主要直连范围 | 主要代理范围 | 默认未命中 |
|---|---|---|---|
| 中国大陆 | cn 地址和域名 | google、greatfire 等 | 代理 |
| 伊朗 | ir 地址、ir 后缀、category-ir、category-gov-ir | 模板列出的境外服务 | 代理 |
| 俄罗斯 | ru 地址、category-ru、category-gov-ru、tld-ru | 模板列出的境外服务 | 代理 |
| 回国 | 本地网络 | cn 地址和域名 | 最终规则明确直连 |

[标签目录](../root/etc/xroute/scripts/geo_catalog.uc) 提供模板和数据源依赖，[模板生成器](../root/etc/xroute/scripts/apply_preset.uc) 决定插入位置。首页分别检查地区必需标签与重建模板所需标签。缺少标签时在基础分流设置更换对应源并更新文件。

### 节点与订阅

[节点解析](../root/etc/xroute/scripts/update_subscriptions.uc)和[出站生成](../root/etc/xroute/scripts/gen_outbounds.uc)负责不同阶段。可用节点包括 VLESS、VMess、Trojan、Shadowsocks、Hysteria2、WireGuard、SOCKS、HTTP。按协议设置 TLS、REALITY、传输、分片、多路复用和链式上游。订阅链接格式与手工配置范围有区别，导入异常先核对协议、传输和加密方法。

订阅更新合并节点和来源，已被引用而在新订阅中消失的节点需要重新选择。删除前检查主节点、均衡池、链式上游、专属规则和设备出口。显示名相同不表示节点 ID 相同。出站生成器根据内核版本选择配置结构，26.12 起为六类协议生成扁平字段，旧版保留嵌套格式。

<a id="apply"></a>
## 3. 保存后何时生效

页面草稿 → 校验和提交 UCI → 生成候选配置与计划 → 比较 NFT 和 Xray 差异 → 应用 → 读取运行状态。提交成功、编译成功和后台重载完成分别确认。

| [智能应用](../root/etc/xroute/scripts/xray_hot.uc)的结果 | 典型触发 | 实际动作 |
|---|---|---|
| stopped / noop | 服务未启用或结果相同 | 不拉起新实例 |
| hot | 已有均衡目标切换、可单独替换的出站、仅路由改变 | 通过本地 API 更新，通常影响新连接 |
| fast | 仅内核配置变化 | 校验后只重启 xray-c，保留 dnsmasq 和 NFT |
| full | 端口、NFT、有效模式、FakeDNS 开关或 IPv6 方案变化 | 完整重载网络和服务状态 |

节点切换和订阅更新优先热切换。新增节点引导域名、池成员变化、端口重排或 API 失败可能触发更大范围重载。显式重启、模板应用和资源更新另有重载入口。旧连接仍走旧出口时先观察新连接。

### 启动过程和运行文件

[init 脚本](../root/etc/init.d/xroute)检查启用状态、运行依赖和表归属，准备资源并调用[配置生成器](../root/etc/xroute/scripts/generate_client.uc)。内核 run -test 校验通过后应用策略路由和 [NFT 模板](../root/etc/xroute/scripts/firewall_post.ut)。procd 管理内核、DNS 守护和日志清理。低内存设备会调整 Go 内存参数，重载时可能先停旧实例并保留转发策略，校验失败则尝试恢复原配置。

| 路径 | 负责的内容 |
|---|---|
| /etc/config/xroute | 持久配置。不要把包含凭据的完整文件公开 |
| /etc/xroute/resources/ 和 /etc/xroute/ruleset/ | 地区库、版本、订阅缓存、sub_geosite.dat、sub_compiled.json |
| /var/run/xroute/xray-c.json | 内核入站、出站、DNS、路由和均衡器，含节点参数 |
| /var/run/xroute/plan.json | 有效模式、IPv6、兜底方向、设备和专属目标端口映射 |
| /var/run/xroute/rules.nft | 生成结果。实际生效情况看内核 inet xroute 表和计数器。插件检查归属后重建自己的表 |
| /var/run/xroute/ | 日志、守护状态、探测结果和标记。手工编辑运行文件不会持久化 |

默认端口为 API 5329、混合代理 5330、FakeDNS 透明入口 5331、普通透明入口 5332、DNS 5333、HTTP 代理 5334、NFT 强制代理 5335。NFT 专属节点从普通透明端口加 4 开始，最多 14 个不同目标。设备端口从 5350 分配，实际映射以计划为准。

<a id="dns"></a>
## 4. DNS 查询如何得到答案

设备向路由器查询时，dnsmasq 负责本地解析并将上游请求交给 Xray。外部 TCP/UDP 53 还可按接管范围重定向。使用加密 DNS 的客户端未必经过 53。FakeDNS 开启时，旁路设备需要真实解析路径。

### 期望 GeoIP 与防污染回退

在 Xray 规则的 DNS 设置中，开启防污染回退后，直连解析且兜底走代理的规则按以下条件筛选答案。期望 GeoIP 可填多个标签，留空默认 cn。开关只改变该条规则的校验方向。

| 方向 | 写入 Xray 的字段 | 处理方式 |
|---|---|---|
| 必须命中（默认） | expectedIPs | 保留命中任一指定地区的地址，沿用旧版私网地址例外 |
| 不得命中 | unexpectedIPs | 排除命中任一指定地区的地址。只有明确填写 private 时才排除私网 |

例如选择 cn 并关闭开关，混合答案会去掉中国地址。只有筛选后无可用结果时才回退。关闭防污染回退总开关时两个字段均不生成。DNS Guard 的直连恢复配置也沿用同一方向。

### 分流模式的生成顺序

1. **静态 Hosts 和拒绝。** 每行匹配键在前，后接一个或多个值。同键 IP 合并去重。healthcheck.xroute.internal 留给守护。纯域名拒绝可生成 #3 即 NXDOMAIN。带端口或协议限制的自动拒绝不会封掉整个域名，显式 DNS 拒绝另计。
2. **引导解析。** 节点及需要引导的解析服务器主机名经 dns-direct-nodes 走 WAN，避免启动依赖代理自身。
3. **按业务规则分配 DNS。** 跳过 NFT 和无域名的条目。可跟随业务目标、单选直连或代理、指定兜底、拒绝或不生成 DNS 规则。一次解析无法完整重现设备、协议和端口条件。
4. **订阅。** 在首个启用的广告、代理域名、直连域名或最终规则之前插入。直连桶用直连 DNS，专属和代理桶进入代理解析分支。订阅拒绝考虑早于它的放行及静态 Hosts，业务拒绝桶独立保留。
5. **FakeDNS。** 域名列表为空时，适用的自动代理域名在原位使用假地址。显式列表通常在首个代理解析位置插入一次，前面的规则仍优先。没有合适位置时在兜底前补入。未命中域名仍交给兜底。
6. **兜底。** 最后追加 dns-default-*。直连规则开启结果校验且兜底走代理时，解析结果可按预期地区和私网 IP 校验，不符合时继续回退。命中缓存时可能不发起新的上游请求。

| 兜底 DNS 的实际方向 | 常用模式 | 自动域名策略 | 最终业务规则为 auto |
|---|---|---|---|
| 直连 | 黑名单，列出需代理对象 | AsIs | 直连 |
| 代理 | 白名单，列出可直连对象 | IPIfNonMatch | 主代理 |
| 无法识别 | 服务器连接交给 Xray 自身路由 | 按最终规则推导 | 两者均未指定时倾向代理 |

兜底 DNS 出口为 auto 时，WAN、本机和私网地址直连。中国大陆、伊朗、俄罗斯模板分别使用 CN、IR、RU。当前地区预置 DNS 直连，其他地区预置 DNS 和已知海外公共 DNS 走代理。其他公网 IPv4、IPv6 地址命中当前地区 GeoIP 时直连。无法识别的服务器交给 Xray 路由，程序不会先解析陌生的 DNS 主机名来猜测地区。回国路线保留原有的直连默认值。手动指定的出口、域名策略和最终规则各自优先。

ECS 可关闭、自动或手工指定。直连和显式兜底可使用客户端网段，普通代理 DNS 不发送 ECS。FakeDNS 默认关闭，地址池为 198.18.0.0/15 和 fc00::/18，默认池大小 65535。避免与真实网络冲突。

例如，代理 DNS 返回中国真实 IP，后续连接可能先被 NFT 地区直连规则放行。反之，直连 DNS 返回境外 IP，后续仍可能代理。两种情况都应分别核对 DNS 查询和业务连接。

<a id="traffic"></a>
## 5. 一条连接的实际分流顺序

以下是普通地区模板的生成顺序。停用、调整或提前命中会改变后续可达的条目。先找连接入口，再找该入口的首个有效命中。规则查询无法完全重建实时嗅探、DNS 缓存和连接跟踪。

### 分流与 IP 查询

LuCI 和 GL.iNet 共用 `geo_lookup`。防火墙生成器过滤并重排规则后，在 `rules.nft` 首行写入规则索引。只有内核接受规则后，启动脚本才替换这个文件。查询按索引顺序检查对应地址族的内核集合，保留仅端口规则占用的编号，并在地区规则前插入订阅命中。没有可用索引时提示启动或重载。不要用编辑页顺序反推集合编号。

例如，`223.5.5.5` 命中 CN 直连集合时显示直连，即使配置里 QUIC 排在它之前。查询展示地址匹配候选项，不保证特定设备、协议或端口的实际出口。多标签合并集合只显示规则名，不能从一次命中推断全部 GeoIP 标签。

### NFT 局域网路径

| 顺序 | 阶段 | 判断 |
|---|---|---|
| 1 | 独立钩子 | 设备拒绝、外部 DNS、旁路 DNS 和 DNAT 有独立路径。DNAT 可改目标 IP、端口或回送源设备 self |
| 2 | xroute_mangle_lanac | 过滤接口、另行处理的 53、自身标记、已建立透明套接字、回包和本机地址，执行旁路和接管名单 |
| 3 | xroute_mangle_prerouting 起始 | 先识别 FakeDNS 池，再放过本地地址。假地址可能落在保留范围 |
| 4 | 强制全局设备 | 专属全局和主全局设备提前选择入口 |
| 5 | 基础保护 | 私网直连、853 保护、公共 DNS IP 指定代理、可选 STUN/VPN UDP 直连 |
| 6 | 自定义 NFT | 按 UCI 顺序匹配 IP、网络和端口。DNAT 见前述 NAT 路径 |
| 7 | 订阅 IP | 首次遇到地区直连 IP、QUIC 或代理 IP 之前插入。顺序为拒绝、直连、专属节点、主代理。没有锚点时在循环后补入 |
| 8 | 地区 IP 和 UDP 443 | 地区直连 IP → UDP 443 拒绝 → 地区或服务代理 IP |
| 9 | 剩余连接 | 根据接管条件进入普通透明入口或设备分流入口，交 Xray 判断 |

路由器本机走独立的 xroute_mangle_output。启用本机代理时先排除自身标记、DNS、回包和本机目标，假地址和需要代理的连接打标并由策略路由回送。透明代理报文若仍从非回环接口离开，出口保护会丢弃。仅接管 TCP 时，普通 UDP 不经过此透明入口。

### Xray 分流路径

1. dns-in → dns-out，随后是节点引导、专用 DNS 和兜底 DNS 的明确出口。混合入站的代理 IPv6 探测目标有专门路由。
2. 已启用的地区 DoH 拒绝及浏览器、iCloud 探测域名保护提前放置。
3. 强制主代理、NFT 专属节点、设备全局入口按标签选出口。UDP 443 保护在对应出口前执行。
4. 普通地区模板先放 BT/PT 直连，再按 UCI 顺序放自定义 Xray 规则，包括日志快捷规则。回国模板把 BT/PT 放在目标地区域名之后。
5. 在广告、代理域名、直连域名、最终规则的首个启用位置前插入订阅域名。依次为拒绝、直连、专属节点、主代理。无锚点则末尾补入。
6. 广告拒绝 → 代理域名 → 直连域名 → 最终兜底。对原本指向主代理的规则，设备分流专属入口可在通用规则之前匹配指定节点。

同时包含域名和 IP 的自定义规则拆为两条实现任一命中。来源、端口、网络和协议条件仍保留。嗅探提供域名或协议线索。

### 全局模式

明确选择全局或缺库强制全局时，运行配置独立生成。WAN 引导节点域名，普通 DNS 通过代理使用 Cloudflare DoH，保留静态 Hosts，关闭 FakeDNS。Xray 先处理 DNS 和保留地址，再处理设备入口，最后把其余 TCP、UDP 交给全局代理。普通地区订阅、广告和 QUIC 镜像不叠加。设备拒绝、旁路、接口限制和本地保护仍需单独考虑。

<a id="quic"></a>
## 6. UDP 443 到底在哪拦截

**一个开关，两处执行。FakeDNS 复用 Xray 的判断。** rule_nft_quic 按 UDP 目标端口 443 匹配。其他占用该端口的 UDP 应用也受影响。普通 TCP 443 和改用其他端口的 QUIC 不在此条件内。

| 场景 | 处理 |
|---|---|
| 真实 IP 走普通 NFT 分流 | 已直连的地区 IP 提前返回。剩余命中时 LAN 侧设置 0x167 并在 forward 拒绝，本机输出链可直接拒绝 |
| NFT 先选定主代理或专属节点 | 可能跳过后面的 NFT 拒绝行。Xray 在强制代理入站的出口前补拦 |
| FakeDNS 假地址 | 先转入假地址或设备入口，Xray 恢复域名后判断代理路径。FakeDNS 没有第三套独立阻断 |
| SOCKS、设备分流等 Xray 路径 | 订阅代理、模板代理域名、走代理的最终规则之前有镜像。提前命中的自定义 Xray 规则不会统一再经过最终拦截 |
| 旁路、全局、回国 | 旁路设备跳过普通透明分流。全局有独立规则。回国模板默认不创建此开关 |

嗅探中的 quic 是协议识别，DNS 对 64、65 类型的处理影响服务发现。两者都不同于拒绝 UDP 443。多条镜像分别限定入站或域名，首条命中即结束。Xray 读取预设 ID 的启用状态，镜像条件固定为 UDP 443。不要把编辑 NFT 端口理解成同步改变所有镜像。

<a id="devices"></a>
## 7. 设备、接管范围和 IPv6

先检查监听接口与接管名单，再检查设备。可用 MAC、IPv4、IPv6 或地址段识别。仅接管名单内设备时，名单外设备默认不进入分流。

| 模式 | 业务结果 |
|---|---|
| proxy | 跟随系统分流，命中直连时仍直连 |
| bypass | 绕过普通透明代理，启用 FakeDNS 时需要真实解析 |
| reject | 由设备过滤规则处理，优先查设备策略 |
| global | 非本地目标提前进入强制主代理入口 |
| outbound | lan-tproxy-s-* 只替换主代理部分。明确指向其他节点的规则仍按原目标 |
| outbound 加全局 | lan-tproxy-g-* 强制使用指定节点，仍受更早的保护和本地例外约束 |

WAN 是否有可用公网 IPv6 决定本地接管能力。代理 DNS 的 IPv4-only 设为自动时，还要求当前主节点与探测记录一致且本地、代理 IPv6 探测均成功，才开放代理侧双栈。没有有效记录先使用 IPv4。主节点探测不能代表所有专属出口。关闭有效 IPv6 接管时还有公网 IPv6 转发保护。

[WAN 检测](../root/etc/xroute/scripts/wan_check.uc)比较接口和节点解析快照。[代理 IPv6 探测](../root/etc/xroute/scripts/probe_proxy_ipv6.uc)更新 proxy_ipv6_probe.json。切换后应区分旧连接、旧探测和新 DNS 策略。

<a id="guard"></a>
## 8. DNS Guard、断网和日志

[守护程序](../root/etc/xroute/scripts/dns_guard.uc)分别观察 Xray 本地 DNS、直连域名和 dnsmasq。健康域名能回答只证明本地响应，无法证明代理服务器可上网。

| 状态 | 行为和边界 |
|---|---|
| ready / retrying | 正常约 10 秒探测，失败时约 3 秒重试 |
| unavailable | 连续三次本地失败后请求 procd 恢复 xray-c，每分钟最多一次。保留防火墙策略 |
| direct_dns_failed | 另行检查地区直连域名，排除被静态 Hosts 覆盖的探测项 |
| direct_recovery | 有可识别直连分组且持续失败时，尝试在回环 45934 启动临时解析器。直连域名走可用上游，其他请求仍交原 DNS。全局模式不启用 |
| redirect_failed | 检查 dnsmasq 进程、转发文件和前端健康，限频修复并重启 dnsmasq |

连续恢复后将前端切回正常解析器并停掉临时实例。远端节点失联时不会为了恢复访问把代理请求统一改为直连。主动停止服务会执行正常清理，与运行期恢复不同。

| 文件 | 内容 | 清理策略 |
|---|---|---|
| xroute.log | 生成、加载、订阅、守护和错误 | 128 KiB 阈值，保留最近 400 行 |
| xray-c.log | 内核告警和错误 | 256 KiB 阈值，保留最近 1500 行 |
| xray-dns.log | access 和 dnsLog 共用的原始记录 | 64 KiB 阈值，保留约 48 KiB 完整行 |

[清理程序](../root/etc/xroute/scripts/clean_log.sh)启动立即检查，此后每 5 秒检查一次。原文件在间隔内可能短时超过阈值。历史查询最多读取末尾 65,536 字节。清空合并日志不清空 DNS，清空全部日志包含三者。

dns_unmatched_list 包含兜底、直连和代理分类。提取 got answer 与 cache HIT，过滤健康域名、本地后缀和部分空响应。同分类同域名聚合，保留次数、最后时间和最多六个不同 IP。快捷分流会从其他快捷组移除该域名，再加入直连、代理或拒绝组。加载模板不会强塞出口查询域名。

<a id="updates"></a>
## 9. 四条更新流程

| 对象 | 如何处理 | 生效方式 |
|---|---|---|
| 节点订阅 | 下载、解析、合并来源和引用 | 手动或定时，尝试热切换 |
| 规则订阅 | 按域名和地址分类，编译、去重 | 保存并应用优先用缓存，缺失时下载。全部更新主动刷新 |
| 地区库 | 分别获取 GeoIP 和 GeoSite 的版本、资源和标签 | GeoIP 可能改变 NFT，GeoSite 主要影响内核。缺库解除需重算模式 |
| 软件 | 插件包和 Xray 分别检查正式版 | 点击对应更新项才安装，订阅定时任务不升级软件 |

[订阅编译器](../root/etc/xroute/scripts/update_rule_subs.uc)按拒绝、直连、专属节点、主代理分配重复条目。不同专属节点按 UCI 顺序，同一目标共用集合。这个优先级仅适用于订阅内部，无法消除所有重叠网段和域名模式。

出厂 11 项订阅默认关闭，涵盖 NAT/STUN、Steam、游戏 CDN、国内登录、IPTV、直连补丁、AI、哔哩哔哩港澳台、代理补丁和两项广告。它们和基础分流的广告开关独立。小内存设备首次初始化可能关闭基础广告，升级保留用户选择。

[定时入口](../root/etc/xroute/scripts/update_crond.sh)由服务管理。启用自动更新后按指定小时运行，默认凌晨 2 点。先用[资源更新器](../root/etc/xroute/scripts/update_resources.sh)处理地区库，再处理规则和节点订阅，根据差异选择重载。停止服务移除自身定时项。

### 软件安装

1. 两端先读取 software_status，有任务就继续显示进度。check_updates 从 APK 或 opkg 获取插件包版本，从当前内核读取 Xray 版本。直接覆盖开发文件不会改变已安装包的版本号。
2. 分别查询 dazhn/xroute 和 XTLS/Xray-core 的最新正式版。优先使用 GitHub API，失败时查发布页跳转。自动查询成功后缓存 5 分钟，用户手动重新查询时绕过缓存。启用服务时通过本地 HTTP 代理访问。
3. install_update 只接收组件和版本。[更新脚本](../root/etc/xroute/scripts/update_software.sh)加锁，核对版本、平台、空间和发布资产 SHA-256。缺摘要或校验失败则停止。
4. 按系统选择 APK 或 IPK。存在 GL.iNet 界面时同时取同版安装器。后端成功而界面失败时可重试补装界面。
5. 内核支持 ARM64、x86-64。服务运行时按候选版本生成临时配置，校验成功后安装至 /usr/libexec/xroute/xray 并重载。校验失败保留原内核，切换后启动检查失败则撤销独立内核，尝试恢复系统 /usr/bin/xray。
6. 查看 /var/run/xroute-update/state 和同目录 log 区分查询、下载、摘要校验、内核配置、安装、界面和重载故障。

<a id="fixes"></a>
## 10. 按症状排查

| 现象 | 核对顺序 |
|---|---|
| 仍全部代理 | 实际模式 → 是否缺库 → 设备全局 → 兜底 |
| 地区不能应用 | 文件标签 → 模板附加标签 → 更换对应源并下载 |
| DNS 分类和出口不同 | Hosts 与缓存 → 实际地址 → NFT 首次命中 → Xray 入站和设备出口 |
| 自定义域名无效 | NFT 是否提前处理 → 嗅探域名 → DNS 拒绝 → Xray 顺序和复合条件 |
| 开 FakeDNS 后部分设备断网 | 设备接管范围 → 已缓存假地址 → 旁路解析 → 假地址恢复入口 |
| UDP 443 仍可用 | 实际传输协议 → UDP 接管 → 有效模式 → 提前直连或自定义规则 → 入站镜像 |
| 节点在线但解析失败 | dnsmasq → 节点引导 → 两类上游 → 代理 IPv6 → 远端服务 |
| 更新后仍无变化 | 草稿提交 → 编译结果 → 后台任务 → 运行配置 → 旧连接 |

<a id="tests"></a>
### 只读核对

按需执行。输出可能包含局域网地址或访问记录，分享前应脱敏。

```sh
ubus call xroute mode_status
ubus call xroute runtime_status
ubus call xroute software_status
uci -q get xroute.rule_nft_quic.enabled
nft list chain inet xroute xroute_mangle_prerouting
nft list chain inet xroute xroute_filter_forward
cat /var/run/xroute/dns-guard.state
wc -c /var/run/xroute/xray-dns.log
```

排查单条连接时同时记录设备、目标域名、实际 IP、协议和端口，再对照同一时刻的规则、计数和日志。可选链不存在时先确认功能是否开启。
