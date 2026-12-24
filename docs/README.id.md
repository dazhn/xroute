# LuCI App XRoute (Xray-Core)

[English](../README.md) | [简体中文](README.zh-CN.md) | [فارسی](README.fa.md) | [Русский](README.ru.md) | [Türkmençe](README.tk.md) | [Türkçe](README.tr.md) | [Bahasa Indonesia](README.id.md) | [Tiếng Việt](README.vi.md) | [Беларуская](README.be.md)

> This translation may be outdated. See the [English README](../README.md) for current behavior and instructions.

Platform proksi transparan OpenWrt LuCI yang modern dan ringan, dibangun secara native untuk **Xray-Core 26.x** (`aarch64` / `x86_64`) dan **firewall4 (nftables)**.

---

## Tangkapan Layar

| Beranda | Pengaturan Routing & DNS |
| :---: | :---: |
| ![Beranda](images/home.png) | ![Pengaturan Routing & DNS](images/routing.png) |

| Kontrol Akses | Log DNS Langsung |
| :---: | :---: |
| ![Kontrol Akses](images/control.png) | ![Log DNS Langsung](images/logs.png) |

---

## Fitur Utama

- **Mesin Xray-Core 26.x Native**: Mendukung VLESS (REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade), VMess, Trojan, Shadowsocks (AEAD / 2022 / UoT), Hysteria2, WireGuard, SOCKS5, HTTP(S), proksi berantai multi-hop (`dialer_proxy`), TLS Fragment (Anti-DPI), serta penyeimbangan beban multi-node (`leastPing` / `roundRobin` / `random`).
- **Offloading nftables Tingkat Kernel**: `table inet xroute` mandiri dengan jalur cepat TProxy dan force-proxy dinamis `dnsmasq nftset`. Seluruh set GeoIP regional (termasuk `CN`, `IR`, `RU`, `TR`, `TM`, `ID`, `VN`, `BY`) didekode langsung dari `geoip.dat` dan disimpan dalam cache `tmpfs` tanpa file daftar IP eksternal.
- **DNS Anti-Polusi 3-Tingkat**:
  - **Direct DNS (dengan ECS)** untuk domain domestik dan hostname node (DNS WAN ISP otomatis atau DoH/UDP kustom).
  - **Proxy DNS (ketat tanpa ECS)** untuk domain proksi eksplisit guna melindungi IP asli Anda.
  - **Fallback DNS (dengan ECS)** untuk domain yang tidak cocok — beralih secara mulus antara perilaku Daftar Putih (fallback luar negeri) dan Daftar Hitam (fallback domestik).
  - Perlindungan kebocoran **FakeDNS** dan **DNS-Guard** bawaan.
- **8 Preset Regional Bawaan & Deteksi Otomatis**: Templat perutean dan DNS siap pakai untuk `🇨🇳 中国大陆`, `🇨🇳 中国大陆 (回国)`, `🇮🇷 ایران`, `🇷🇺 Россия`, `🇹🇲 Türkmenistan`, `🇹🇷 Türkiye`, `🇮🇩 Indonesia`, `🇻🇳 Việt Nam`, dan `🇧🇾 Беларусь` (dengan pemblokiran iklan aktif secara default). Setelah mengunduh `GeoIP` dan `GeoSite` pada Mode Global awal, wilayah yang sesuai akan terdeteksi secara otomatis dari bahasa atau zona waktu router Anda.
- **Dasbor 2×2 Modern & Manajemen Node**:
  - Status Xray langsung, RAM/PID/pengguna sandbox, tombol aktif/nonaktif proksi transparan satu klik, pergantian mode & wilayah, pembaru GeoIP/GeoSite, uji latensi Baidu/Google, serta pemeriksaan IP Keluar Proksi secara langsung.
  - Pengelola langganan (Base64 / SIP008 / Clash YAML) dengan pembaruan otomatis terjadwal, filter pencarian, TCPing batch 6-konkuren dengan `SO_MARK`, dan **berbagi kode QR offline tanpa dependensi** untuk node individual maupun URL langganan.
- **Pencarian Rute & IP**: Uji URL, domain, atau IP apa pun terhadap aturan aktif Anda (`Cocokkan Aturan`) dan periksa resolusi **Direct DNS** serta **Proxy DNS** secara terpisah.
- **Kontrol Akses LAN**: Kebijakan per perangkat (Bawaan / Global / Langsung / Tolak / Node Proksi Khusus) dengan pengikatan sewa statis DHCP satu klik.
- **Keamanan Sandbox Non-Root**: Menjalankan Xray di bawah pengguna khusus tanpa hak istimewa `xroute` (`uid:534`) melalui `ujail` OpenWrt dengan kapabilitas minimal (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`).
- **9 Bahasa Antarmuka Bawaan**: Bahasa Inggris (bawaan) ditambah 简体中文, فارسی, Русский, Türkmençe, Türkçe, Bahasa Indonesia, Tiếng Việt, dan Беларуская.

---

## Persyaratan

- OpenWrt 23.05+ / 24.10+ / 25.12+ dengan `firewall4` (`nftables`)
- Paket: `xray-core`, `kmod-nft-tproxy`, `kmod-nft-socket`, `ucode-mod-digest`, `ucode-mod-socket` (dan `conntrack` opsional untuk pengosongan koneksi instan)

---

## Instalasi

Unduh paket `.apk` (OpenWrt 25.12+) atau `.ipk` (OpenWrt 23.05 / 24.10) terbaru dari halaman **Releases** dan unggah ke `/tmp/` di router Anda.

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

Muat ulang LuCI di peramban Anda dan buka **Layanan → XRoute**.

---

## Panduan Cepat

1. **Tambahkan Node atau Langganan**
   - Buka **Beranda → Node & Langganan → Pengaturan Langganan**, tempel URL langganan Anda, klik **Simpan pengaturan saat ini**, lalu klik **Perbarui langganan**.
   - Sebagai alternatif, buka **Node Bawaan** dan klik **Impor tautan berbagi** (mendukung `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, `http(s)://`).
   - Klik **Aktifkan** pada sebuah node (atau pilih beberapa node di **Opsi Node & Proksi** untuk penyeimbangan beban).

2. **Jalankan & Unduh GeoData**
   - Pada instalasi baru tanpa `geoip.dat` / `geosite.dat`, layanan akan otomatis berjalan dalam **Mode Global**.
   - Centang **Proksi Transparan** untuk menjalankan Xray, lalu klik **Perbarui** pada **GeoIP** dan **GeoSite** di kartu kanan bawah.
   - Setelah kedua berkas selesai diunduh, plugin akan otomatis mendeteksi wilayah Anda dari bahasa LuCI atau zona waktu router dan beralih ke **Mode Proksi**.

3. **Sesuaikan Perutean & DNS (Opsional)**
   - Buka **Pengaturan Perutean** untuk menyesuaikan Direct / Proxy / Fallback DNS, mengaktifkan **FakeDNS**, atau menambahkan aturan domain kustom (aturan kustom baru otomatis disisipkan tepat di atas **Blokir Iklan** sehingga memiliki prioritas lebih tinggi daripada aturan preset).
   - Gunakan **Pencarian Rute & IP** di bagian bawah halaman Perutean untuk memverifikasi kecocokan aturan dan membandingkan resolusi Direct vs. Proxy DNS.

4. **Kontrol Per Perangkat (Opsional)**
   - Buka **Kontrol Akses** untuk mengatur Langsung (Lewati Proksi), Proksi Global, Tolak, atau Node Proksi Khusus bagi perangkat LAN tertentu berdasarkan MAC/IP.

---

## Lisensi

[GPL-2.0-only](../LICENSE)
