# LuCI App XRoute (Xray-Core)

[English](../README.md) | [简体中文](README.zh-CN.md) | [فارسی](README.fa.md) | [Русский](README.ru.md) | [Türkmençe](README.tk.md) | [Türkçe](README.tr.md) | [Bahasa Indonesia](README.id.md) | [Tiếng Việt](README.vi.md) | [Беларуская](README.be.md)

> This translation may be outdated. See the [English README](../README.md) for current behavior and instructions.

**Xray-Core 26.x** (`aarch64` / `x86_64`) ve **firewall4 (nftables)** için yerel olarak geliştirilmiş modern, hafif bir OpenWrt LuCI şeffaf proxy platformu.

---

## Ekran Görüntüleri

| Ana Sayfa | Yönlendirme ve DNS |
| :---: | :---: |
| ![Ana Sayfa](images/home.png) | ![Yönlendirme ve DNS](images/routing.png) |

| Erişim Kontrolü | Canlı DNS Günlüğü |
| :---: | :---: |
| ![Erişim Kontrolü](images/control.png) | ![Canlı DNS Günlüğü](images/logs.png) |

---

## Temel Özellikler

- **Yerel Xray-Core 26.x Motoru**: VLESS (REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade), VMess, Trojan, Shadowsocks (AEAD / 2022 / UoT), Hysteria2, WireGuard, SOCKS5, HTTP(S), çok atlamalı Zincir Proxy (`dialer_proxy`), TLS Parçalama (Anti-DPI) ve çoklu düğüm Yük Dengeleme (`leastPing` / `roundRobin` / `random`) desteği.
- **Çekirdek Düzeyinde nftables Hızlandırma**: TProxy hızlı yolu ve `dnsmasq nftset` dinamik zorunlu proxy ile bağımsız `table inet xroute`. Tüm bölgesel GeoIP kümeleri (`CN`, `IR`, `RU`, `TR`, `TM`, `ID`, `VN`, `BY` dahil) harici IP liste dosyaları olmadan doğrudan `geoip.dat` dosyasından çözümlenir ve `tmpfs` üzerinde önbelleğe alınır.
- **3 Katmanlı Kirlenme Karşıtı DNS**:
  - **Doğrudan DNS (ECS ile)**: Yurt içi alan adları ve düğüm ana bilgisayar adları için (otomatik İSS WAN DNS veya özel DoH/UDP).
  - **Proxy DNS (kesinlikle ECS Yok)**: Gerçek IP adresinizi korumak için açık proxy alan adları için.
  - **Yedek DNS (ECS ile)**: Eşleşmeyen alan adları için — Beyaz Liste (yurt dışı yedek) ve Kara Liste (yurt içi yedek) davranışları arasında sorunsuz geçiş yapın.
  - Yerleşik **FakeDNS** ve **DNS-Guard** sızıntı koruması.
- **8 Yerleşik Bölgesel Ön Ayar ve Otomatik Algılama**: `🇨🇳 中国大陆`, `🇨🇳 中国大陆 (回国)`, `🇮🇷 ایران`, `🇷🇺 Россия`, `🇹🇲 Türkmenistan`, `🇹🇷 Türkiye`, `🇮🇩 Indonesia`, `🇻🇳 Việt Nam` ve `🇧🇾 Беларусь` için kullanıma hazır yönlendirme ve DNS şablonları (varsayılan olarak Reklamları Engelle etkindir). Başlangıçtaki Genel Modda `GeoIP` ve `GeoSite` indirildikten sonra, dilinizden veya yönlendirici saat diliminizden uygun bölge otomatik olarak algılanır.
- **Modern 2×2 Kontrol Paneli ve Düğüm Yönetimi**:
  - Canlı Xray durumu, RAM/PID/sandbox kullanıcısı, tek tıkla şeffaf proxy anahtarı, mod ve bölge değiştirme, GeoIP/GeoSite güncelleyici, Baidu/Google gecikme testi ve canlı Proxy Çıkış IP'si sorgulama.
  - Zamanlanmış otomatik güncellemeler, arama filtresi, 6 eşzamanlı `SO_MARK` toplu TCPing ve hem tekil düğümler hem de abonelik URL'leri için **bağımlılıksız çevrimdışı QR kod paylaşımı** içeren abonelik yöneticisi (Base64 / SIP008 / Clash YAML).
- **Yönlendirme ve IP Sorgulama**: Herhangi bir URL'yi, alan adını veya IP'yi etkin kurallarınıza göre test edin (`Kuralları Eşleştir`) ve **Doğrudan DNS** ile **Proxy DNS** çözümlemelerini bağımsız olarak inceleyin.
- **LAN Erişim Denetimi**: Tek tıkla DHCP statik kiralama bağlama ile cihaz bazlı politikalar (Varsayılan / Genel / Doğrudan / Reddet / Özel Proxy Düğümü).
- **Root Olmayan Sandbox Güvenliği**: Xray'i OpenWrt `ujail` aracılığıyla minimum yetkilerle (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`) özel yetkisiz `xroute` (`uid:534`) kullanıcısı altında çalıştırır.
- **9 Yerleşik Arayüz Dili**: English (varsayılan) ile birlikte 简体中文, فارسی, Русский, Türkmençe, Türkçe, Bahasa Indonesia, Tiếng Việt ve Беларуская.

---

## Gereksinimler

- `firewall4` (`nftables`) içeren OpenWrt 23.05+ / 24.10+ / 25.12+
- Paketler: `xray-core`, `kmod-nft-tproxy`, `kmod-nft-socket`, `ucode-mod-digest`, `ucode-mod-socket` (ve anlık bağlantı temizleme için isteğe bağlı `conntrack`)

---

## Kurulum

**Releases** sayfasından en son `.apk` (OpenWrt 25.12+) veya `.ipk` (OpenWrt 23.05 / 24.10) paketini indirin ve yönlendiricinizdeki `/tmp/` dizinine yükleyin.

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

Tarayıcınızda LuCI'yi yenileyin ve **Servisler → XRoute** menüsünü açın.

---

## Hızlı Başlangıç

1. **Düğüm veya Abonelik Ekleyin**
   - **Ana Sayfa → Düğümler ve Abonelikler → Abonelik Ayarları** bölümünü açın, abonelik URL'lerinizi yapıştırın, **Geçerli ayarları kaydet** düğmesine tıklayın ve ardından **Abonelikleri güncelle** düğmesine tıklayın.
   - Alternatif olarak **Varsayılan Düğümler** sekmesine gidin ve **Paylaşım bağlantılarını içe aktar** düğmesine tıklayın (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, `http(s)://` desteklenir).
   - Bir düğümde **Etkinleştir** düğmesine tıklayın (veya yük dengeleme için **Düğüm ve Proxy Seçenekleri** bölümünden birden fazla düğüm seçin).

2. **Başlatın ve GeoData'yı İndirin**
   - `geoip.dat` / `geosite.dat` olmadan yapılan temiz bir kurulumda hizmet otomatik olarak **Genel Mod**'da başlar.
   - Xray'i başlatmak için **Şeffaf Proxy** seçeneğini işaretleyin, ardından sağ alttaki kartta **GeoIP** ve **GeoSite** için **Güncelle** düğmesine tıklayın.
   - Her iki dosyanın indirilmesi tamamlandığında eklenti, LuCI dilinizden veya yönlendirici saat diliminizden bölgenizi otomatik olarak algılar ve **Proxy Modu**'na geçer.

3. **Yönlendirme ve DNS'i Özelleştirin (İsteğe Bağlı)**
   - Doğrudan / Proxy / Yedek DNS ayarlarını düzenlemek, **FakeDNS**'i etkinleştirmek veya özel alan adı kuralları eklemek için **Yönlendirme Ayarları** bölümüne gidin (yeni özel kurallar, ön ayarlı kurallara göre öncelik kazanmaları için otomatik olarak **Reklamları Engelle** kuralının hemen üstüne eklenir).
   - Kural eşleşmelerini doğrulamak ve Doğrudan ile Proxy DNS çözümlemelerini karşılaştırmak için Yönlendirme sayfasının altındaki **Yönlendirme ve IP Sorgulama** aracını kullanın.

4. **Cihaz Bazlı Denetim (İsteğe Bağlı)**
   - Belirli LAN cihazları için MAC/IP adresine göre Doğrudan (Proxy Atla), Genel Proxy, Reddet veya Özel Proxy Düğümü ayarlamak üzere **Erişim Denetimi** bölümüne gidin.

---

## Lisans

[GPL-2.0-only](../LICENSE)
