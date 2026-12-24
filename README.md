# LuCI App XRoute (Xray-Core)

[English](README.md) | [简体中文](docs/README.zh-CN.md) | [فارسی](docs/README.fa.md) | [Русский](docs/README.ru.md) | [Türkmençe](docs/README.tk.md) | [Türkçe](docs/README.tr.md) | [Bahasa Indonesia](docs/README.id.md) | [Tiếng Việt](docs/README.vi.md) | [Беларуская](docs/README.be.md)

A modern, lightweight OpenWrt LuCI transparent proxy platform built natively for **Xray-Core 26.x** (`aarch64` / `x86_64`) and **firewall4 (nftables)**.

---

## Screenshots

| Home — Dashboard & Nodes | Routing Settings — DNS & Dual-Engine Rules |
| :---: | :---: |
| ![Home](docs/images/home.png) | ![Routing Settings](docs/images/routing.png) |

| Access Control — Per-Device Policies | Runtime Logs — Live DNS Log & Quick Route |
| :---: | :---: |
| ![Access Control](docs/images/control.png) | ![Runtime Logs](docs/images/logs.png) |

---

## Key Features

- **Native Xray-Core 26.x Engine**: Supports VLESS (REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade), VMess, Trojan, Shadowsocks (AEAD / 2022 / UoT), Hysteria2, WireGuard, SOCKS5, HTTP(S), multi-hop Chain Proxy (`dialer_proxy`), TLS Fragment (Anti-DPI), and multi-node Load Balancing (`leastPing` / `roundRobin` / `random`).
- **Kernel-Level nftables Offloading**: Standalone `table inet xroute` with TProxy fast-path, single-entry `dnsmasq :53` DNS hijack, and instant kernel DNAT bypass for direct/unlisted LAN devices when **FakeDNS** is enabled (zero FakeIP blackholes before DHCP renewal). All regional GeoIP sets (including `CN`, `IR`, `RU`, `TR`, `TM`, `ID`, `VN`, `BY`) are decoded directly from `geoip.dat` and cached in `tmpfs` with zero external IP list files.
- **3-Tier Anti-Pollution DNS**:
  - **Direct DNS (with ECS)** for domestic domains and node hostnames (auto ISP WAN DNS or custom DoH/UDP).
  - **Proxy DNS (strictly No ECS)** for explicit proxy domains to protect your real IP.
  - **Fallback DNS (with ECS)** for unmatched domains — switch seamlessly between Whitelist (overseas fallback) and Blacklist (domestic fallback) behavior.
  - Built-in **FakeDNS** and **DNS-Guard** leak protection.
- **6 Independent GeoIP / GeoSite Sources & Built-in Tag Parser**: Independently select and download `GeoIP` and `GeoSite` directly under **Routing Settings → Region GeoData** with estimated uncompressed sizes — **XTLS Lite** (`~2.1 MB` / `~7.4 MB`), **Loyalsoldier Full** (`~15.9 MB` / `~11.3 MB`), **MetaCubeX Full** (`~15.9 MB` / `~4.2 MB`), **Chocolate4U Iran Full** (`~15.8 MB` / `~8.3 MB`), **DustinWin Full** (`~15.9 MB` / `~4.9 MB`, CN), and **runetfreedom Russia Full** (`~17.3 MB` / `~90.6 MB`), all driven from a single backend catalog (`geo_catalog.uc`). Switching guards automatically **block** sources missing mandatory tags for the current region (requiring a region switch first) and prompt a **confirmation listing non-mandatory missing tags** before downloading. The GeoData rule editor parses real tags straight from installed `.dat` files into a clean searchable browser, highlights unsupported tags, and offers a **one-click Remove Unsupported Tags** action directly on the warning banner.
- **Compiled Subscription Rules with Dedicated Node Routing (GeoData `.dat` + Kernel NFT)**: Simplified one-row-per-subscription UI (**Name**, **Enable**, **Direct / Proxy / Reject / Dedicated Proxy Node**, **Preview**, **Save & Apply**). Automatically converts Clash / Mihomo (`.list` / `.yaml`), Surge, Hosts, and plain lists, then splits and compiles enabled subscriptions into deduplicated buckets with strict priority (**Reject > Direct > Dedicated Nodes > Proxy**; dedicated node buckets are emitted on demand and subscriptions sharing the same node automatically merge into one bucket):
  - **Domains** → compiled Protobuf binary `/etc/xroute/resources/sub_geosite.dat` (`ext:sub_geosite.dat:sub-{reject,direct,proxy}` + on-demand `sub-node-<id>`), eliminating inline domain JSON bloat and RAM spikes.
  - **Pure IPv4/IPv6 CIDRs** → offloaded to kernel nftables sets (`xroute_sub_{reject,direct,proxy}` + on-demand `xroute_sub_node_<id>` routed directly to each node's dedicated TProxy port), with split-tab **Domains / IP** preview modal.
  - Ships with 11 single-URL community subscription presets seeded on first install (all **default OFF** and **freely editable or deletable** — deleted presets are never re-added on upgrade). Changes to subscription rules and Region GeoData sources/toggles are staged locally and applied with explicit **Save & Apply** buttons to avoid redundant recompilation, while System Protection rules (including **BT / PT Direct** and **STUN / VPN UDP Direct**) keep instant quick toggles.
- **Custom Rule Editor**: Reorder custom rules, enter Xray domain match prefixes (`full:`, `keyword:`, `regexp:`), and configure IP, GeoData, ports, network and supported sniffed protocols for the selected engine. Existing rules retain their original engine. Applying a change may require a reload.
- **Regional presets** cover China, Iran, Russia and return-to-China. All four use tags available in XTLS GeoIP Lite and GeoSite. Applying a preset preserves custom and subscription rules.
- **Compact Dashboard & Node Management**:
  - Live Xray status, RAM/version/DNS-Guard, one-click transparent proxy toggle, mode & region switching, non-blocking GeoIP/GeoSite updater, Baidu/Google latency check, and live Proxy Exit IP lookup.
  - Subscription manager (Base64 / SIP008 / Clash YAML) with scheduled auto-updates, search filter, 6-concurrent `SO_MARK` batch TCPing, and **zero-dependency offline QR code sharing** for both individual nodes and subscription URLs.
- **Routing & IP Lookup**: Inspect domain or IP matches against supported configured rules and compiled subscription data, and independently inspect **Direct DNS** and **Proxy DNS** resolutions. The lookup does not reproduce all context of a real connection.
- **LAN Access Control**: Per-device policies (Default / Global / Direct / Reject / Dedicated Proxy Node) with one-click DHCP static lease binding.
- **Mobile Battery Optimization**: Configures `tcpKeepAliveIdle: 600` & `tcpKeepAliveInterval: 15` on TProxy sockets to prevent aggressive 15-second radio wakeups on sleeping iOS/mobile devices.
- **Non-Root Sandbox Security**: Runs Xray under dedicated unprivileged user `xroute` (`uid:534`) via OpenWrt `ujail` with minimal capabilities (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`).
- **Low Footprint & Anti-OOM Protection**: Plugin daemons use only **~3.6 MB RAM** and `xray-core` uses **~45–60 MB** in typical proxy mode. On `<=128 MB` RAM routers, heavy `geosite:category-ads-all` is disabled by default, `GOMEMLIMIT=48MiB` + `GOGC=50` (`96MiB` + `75` on `<=256 MB`) are enforced for both runtime and pre-flight validation, and low-memory reloads use stop-before-validate with automatic rollback.
- **Smart apply and DNS recovery** select hot updates, Xray-only reloads or full reloads. DNS recovery preserves proxy policy. DNS history reads at most 64 KiB.
- **GL.iNet 4.x Native Web UI (Optional)**: Standalone single-script installer for GL.iNet SDK4 (**Applications → XRoute**).
- **9 Built-in UI Languages**: English (default) plus 简体中文, فارسی, Русский, Türkmençe, Türkçe, Bahasa Indonesia, Tiếng Việt, and Беларуская.

---

## Requirements

- OpenWrt 23.05+ / 24.10+ / 25.12+ with `firewall4` (`nftables`)
- Packages: `xray-core`, `kmod-nft-tproxy`, `kmod-nft-socket`, `ucode-mod-digest`, `unzip`, `jsonfilter`, `ucode-mod-socket` (and optional `conntrack` for instant connection flushing)
- Keep `dnsmasq` running and ensure `ip rule` and `flock -w` are supported. Before installation, compare the package hash from `sha256sum` with the release’s `SHA256SUMS`.

---

## Installation

Download the latest `.apk` (OpenWrt 25.12+) or `.ipk` (OpenWrt 23.05 / 24.10) package from the **Releases** page and upload it to `/tmp/` on your router.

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

Refresh LuCI in your browser and open **Services → XRoute**.

### GL.iNet 4.x Native Web UI (Optional)

Install the current `luci-app-xroute` `.apk` or `.ipk` first. It provides the XRoute backend and declares its OpenWrt runtime dependencies. You can leave LuCI Web uninstalled or remove it through the GL.iNet Admin Panel while keeping the XRoute package installed. The GL.iNet UI uses the `xroute` ubus service through GL.iNet's own RPC, sharing the same settings and backend configuration handlers with the LuCI UI.

Download `xroute-glinet-ui_*.sh` from **Releases** and run it offline:

```sh
sh /tmp/xroute-glinet-ui_*.sh
```

Or install directly online in one command:

```sh
curl -fsSL https://raw.githubusercontent.com/dazhn/xroute/main/glinet/install.sh | sh
```

Refresh the GL.iNet Admin Panel and open **Applications → XRoute**. To uninstall:

```sh
sh /tmp/xroute-glinet-ui_*.sh uninstall
```

---

## Quick Start

1. **Add Nodes or Subscriptions**
   - Open **Home → Nodes & Subscriptions → Subscription Settings**, paste your subscription URL(s), click **Save current settings**, then click **Update subscriptions**.
   - Alternatively, go to **Default Nodes** and click **Import share links** (supports `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, `http(s)://`).
   - Click **Activate** on a node (or select multiple nodes in **Load Balancing**).

2. **Start & Download GeoData**
   - New installations start disabled. Select a node and enable XRoute to start in **Global Mode**. Downloading data leaves this mode unchanged.
   - Click **Update** for **GeoIP** and **GeoSite** on the dashboard. Both default to **XTLS Lite** (GeoIP Lite and standard GeoSite). Upgrades preserve your source settings.
   - Once both files are ready, switch to Proxy Mode, select China, Iran, Russia or return-to-China, then apply and confirm the preset.
   - The dashboard checks for stable XRoute and Xray releases. Click **Update** on either tile to download, verify and install that component. XRoute also updates the GL.iNet UI if present. A core update briefly reloads the service and leaves the system Xray binary untouched.

3. **Customize Routing, Subscriptions & DNS (Optional)**
   - Go to **Routing Settings** to adjust Direct / Proxy / Fallback DNS, enable **FakeDNS**, stage changes to built-in **Subscription Rules** (default OFF), or add custom domain/IP rules.
   - Use **Routing & IP Lookup** at the top of the Routing page to verify rule matches and compare Direct vs. Proxy DNS resolution.

4. **Per-Device Control (Optional)**
   - Go to **Access Control** to set Bypass, Global Proxy, Reject, or a Dedicated Proxy Node for specific LAN devices by MAC/IP.

Subscription rule changes are staged in the page. **Save & Apply** downloads enabled rules without a cache and compiles them; **Update All** refreshes downloads before compilation. A successful save or compilation does not guarantee that a background reload has completed. See the [interaction architecture and analysis (Chinese)](docs/interaction-architecture.zh-CN.md) for the data flow and known limitations.

---

## License

[GPL-2.0-only](LICENSE)
