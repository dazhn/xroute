# LuCI App XRoute (Xray-Core)

[English](../README.md) | [简体中文](README.zh-CN.md) | [فارسی](README.fa.md) | [Русский](README.ru.md) | [Türkmençe](README.tk.md) | [Türkçe](README.tr.md) | [Bahasa Indonesia](README.id.md) | [Tiếng Việt](README.vi.md) | [Беларуская](README.be.md)

> This translation may be outdated. See the [English README](../README.md) for current behavior and instructions.

**Xray-Core 26.x** (`aarch64` / `x86_64`) we **firewall4 (nftables)** üçin ýörite döredilen döwrebap, ýeňil OpenWrt LuCI aç-açan proksi platformasy.

---

## Ekran suratlary

| Baş sahypa | Marşrutlaşdyryş we DNS |
| :---: | :---: |
| ![Baş sahypa](images/home.png) | ![Marşrutlaşdyryş we DNS](images/routing.png) |

| Giriş gözegçiligi | DNS žurnaly |
| :---: | :---: |
| ![Giriş gözegçiligi](images/control.png) | ![DNS žurnaly](images/logs.png) |

---

## Esasy aýratynlyklar

- **Ýerli Xray-Core 26.x hereketlendirijisi**: VLESS (REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade), VMess, Trojan, Shadowsocks (AEAD / 2022 / UoT), Hysteria2, WireGuard, SOCKS5, HTTP(S), köp böküşli zynjyrly proksi (`dialer_proxy`), TLS Fragment (DPI garşy) we köp düwünli ýük paýlanyşy (`leastPing` / `roundRobin` / `random`) goldaýar.
- **Ýadro derejesinde nftables ýük azaltmasy**: TProxy çalt ýoly we `dnsmasq nftset` dinamiki mejbury proksisi bilen özbaşdak `table inet xroute`. Ähli sebit GeoIP toplumlary (`CN`, `IR`, `RU`, `TR`, `TM`, `ID`, `VN`, `BY` goşmak bilen) hiç hili daşarky IP sanaw faýly bolmazdan göni `geoip.dat` faýlyndan çözülýär we `tmpfs`-de keşlenýär.
- **3 gatlakly zäherlenmä garşy DNS**:
  - Ýerli domenler we düwün host atlary üçin **Göni DNS (ECS bilen)** (awtomatik ISP WAN DNS ýa-da ýörite DoH/UDP).
  - Hakyky IP salgyňyzy goramak üçin aýdyň proksi domenleri üçin **Proksi DNS (berk ECS-siz)**.
  - Gabat gelmedik domenler üçin **Ätiýaçlyk DNS (ECS bilen)** — Ak sanaw (daşary ýurt ätiýaçlygy) we Gara sanaw (ýerli ätiýaçlyk) tertipleriniň arasynda päsgelsiz geçiň.
  - Içine gurnalan **FakeDNS** we **DNS-Gorag** syzma goragy.
- **Içine gurnalan 8 sebit deslapky sazlamasy we awtomatik kesgitleme**: `🇨🇳 中国大陆`, `🇨🇳 中国大陆 (回国)`, `🇮🇷 ایران`, `🇷🇺 Россия`, `🇹🇲 Türkmenistan`, `🇹🇷 Türkiye`, `🇮🇩 Indonesia`, `🇻🇳 Việt Nam` we `🇧🇾 Беларусь` üçin ulanmaga taýýar ugrukdyrma we DNS şablonlary (mahabatlary bloklamak başdan işjeňleşdirilen). Başlangyç Ählumumy tertipde `GeoIP` we `GeoSite` ýüklenenden soň, degişli sebit siziň diliňizden ýa-da routeryň sagat guşaklygyndan awtomatik kesgitlenýär.
- **Döwrebap 2×2 dolandyryş paneli we düwün dolandyryşy**:
  - Janly Xray ýagdaýy, RAM/PID/sandbox ulanyjysy, bir basyşda aç-açan proksi wyklýuçateli, tertip we sebit çalşygy, GeoIP/GeoSite täzeleýjisi, Baidu/Google gijikme barlagy we janly Proksi çykyş IP barlagy.
  - Meýilleşdirilen awtomatik täzelemeli abuna dolandyryjysy (Base64 / SIP008 / Clash YAML), gözleg süzgüji, 6 ugurdaş `SO_MARK` toplumlaýyn TCPing we hem aýratyn düwünler, hem-de abuna URL-leri üçin **garaşlylyksyz awtonom QR kod paýlaşmasy**.
- **Ugrukdyryş we IP barlagy**: Islendik URL-i, domeni ýa-da IP-ni işjeň düzgünleriňize görä barlaň (`Düzgünleri deňeşdir`) hem-de **Göni DNS** we **Proksi DNS** çözülişlerini aýratynlykda gözden geçiriň.
- **LAN girişe gözegçilik**: Bir basyşda DHCP statiki kärendä baglamak bilen her enjam üçin syýasatlar (Bellenen / Ählumumy / Göni / Ret et / Ýörite proksi düwüni).
- **Root däl sandbox howpsuzlygy**: Xray-i OpenWrt `ujail` arkaly minimal ygtyýarlyklar (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`) bilen ýörite artykmaç hukuksyz `xroute` (`uid:534`) ulanyjysynyň astynda işledýär.
- **Içine gurnalan 9 interfeýs dili**: Iňlisçe (bellenen), şeýle hem 简体中文, فارسی, Русский, Türkmençe, Türkçe, Bahasa Indonesia, Tiếng Việt we Беларуская.

---

## Talaplar

- `firewall4` (`nftables`) bilen OpenWrt 23.05+ / 24.10+ / 25.12+
- Paketler: `xray-core`, `kmod-nft-tproxy`, `kmod-nft-socket`, `ucode-mod-digest`, `ucode-mod-socket` (we baglanyşyklary dessine arassalamak üçin islege bagly `conntrack`)

---

## Gurnama

**Releases** sahypasyndan iň soňky `.apk` (OpenWrt 25.12+) ýa-da `.ipk` (OpenWrt 23.05 / 24.10) paketini ýükläp alyň we routeryňyzdaky `/tmp/` bukjasyna ýükläň.

### OpenWrt 25.12+ (`apk`)

```sh
apk update
apk add xray-core kmod-nft-tproxy kmod-nft-socket ucode-mod-digest ucode-mod-socket
apk add --allow-untrusted /tmp/luci-app-xroute_*.apk
```

### OpenWrt 23.05 / 24.10 (`opkg`)

```sh
opkg update
opkg install xray-core kmod-nft-tproxy kmod-nft-socket ucode-mod-digest ucode-mod-socket
opkg install /tmp/luci-app-xroute_*.ipk
```

Brauzeriňizde LuCI-ni täzeläň we **Hyzmatlar → XRoute** bölümine giriň.

---

## Çalt başlangyç

1. **Düwünleri ýa-da abunalary goşuň**
   - **Baş sahypa → Düwünler we abunalar → Abuna sazlamalary** bölümine giriň, abuna URL salgyňyzy(laryňyzy) goýuň, **Häzirki sazlamalary ýatda sakla** düwmesine basyň, soňra **Abunalary täzele** düwmesine basyň.
   - Ýa-da **Bellenen düwünler** bölümine girip **Paýlaşma baglanyşyklaryny import et** düwmesine basyň (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, `http(s)://` goldaýar).
   - Bir düwünde **Işjeňleşdir** düwmesine basyň (ýa-da ýük paýlanyşy üçin **Düwün we proksi sazlamalary** bölüminde birnäçe düwün saýlaň).

2. **Başladyň we GeoData ýükläň**
   - `geoip.dat` / `geosite.dat` bolmadyk täze gurnamada hyzmat awtomatik **Ählumumy tertip** ýagdaýynda başlaýar.
   - Xray-i işletmek üçin **Dury proksi** bellik gutusyny belläň, soňra aşaky sag kartoçkada **GeoIP** we **GeoSite** ýanyndaky **Täzele** düwmesine basyň.
   - Iki faýl hem ýüklenip gutarandan soň, plugin LuCI diliňizden ýa-da routeryň sagat guşaklygyndan sebitiňizi awtomatik kesgitleýär we **Proksi tertibi** ýagdaýyna geçýär.

3. **Ugrukdyrmany we DNS-i sazlaň (Islege bagly)**
   - Göni / Proksi / Ätiýaçlyk DNS sazlamalaryny üýtgetmek, **FakeDNS** işjeňleşdirmek ýa-da ýörite domen düzgünlerini goşmak üçin **Ugrukdyrma sazlamalary** bölümine giriň (täze ýörite düzgünler deslapky düzgünlerden ileri tutulmagy üçin awtomatik **Mahabatlary blokla** düzgüniniň edil ýokarsyna goýulýar).
   - Düzgün gabat gelmelerini barlamak we Göni hem-de Proksi DNS çözülişlerini deňeşdirmek üçin Ugrukdyrma sahypasynyň aşagyndaky **Ugrukdyryş we IP barlagy** guralyny ulanyň.

4. **Her enjam üçin gözegçilik (Islege bagly)**
   - MAC/IP boýunça belli LAN enjamlary üçin Proksiden geç (Bypass), Ählumumy proksi, Ret et ýa-da Ýörite proksi düwünini bellemek üçin **Girişe gözegçilik** bölümine giriň.

---

## Ygtyýarnama

[GPL-2.0-only](../LICENSE)
