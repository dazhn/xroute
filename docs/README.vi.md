# LuCI App XRoute (Xray-Core)

[English](../README.md) | [简体中文](README.zh-CN.md) | [فارسی](README.fa.md) | [Русский](README.ru.md) | [Türkmençe](README.tk.md) | [Türkçe](README.tr.md) | [Bahasa Indonesia](README.id.md) | [Tiếng Việt](README.vi.md) | [Беларуская](README.be.md)

> This translation may be outdated. See the [English README](../README.md) for current behavior and instructions.

Nền tảng proxy trong suốt OpenWrt LuCI hiện đại, gọn nhẹ, được xây dựng nguyên bản cho **Xray-Core 26.x** (`aarch64` / `x86_64`) và **firewall4 (nftables)**.

---

## Ảnh chụp màn hình

| Trang chủ | Định tuyến & DNS |
| :---: | :---: |
| ![Trang chủ](images/home.png) | ![Định tuyến & DNS](images/routing.png) |

| Kiểm soát truy cập | Nhật ký DNS trực tiếp |
| :---: | :---: |
| ![Kiểm soát truy cập](images/control.png) | ![Nhật ký DNS trực tiếp](images/logs.png) |

---

## Tính năng nổi bật

- **Nhân Xray-Core 26.x nguyên bản**: Hỗ trợ VLESS (REALITY / Vision / XHTTP / gRPC / WS / HTTPUpgrade), VMess, Trojan, Shadowsocks (AEAD / 2022 / UoT), Hysteria2, WireGuard, SOCKS5, HTTP(S), Proxy chuỗi nhiều bước (`dialer_proxy`), Phân mảnh TLS (Chống DPI) và Cân bằng tải đa nút (`leastPing` / `roundRobin` / `random`).
- **Tăng tốc nftables ở cấp độ nhân (Kernel)**: Sử dụng `table inet xroute` độc lập với đường dẫn nhanh TProxy và `dnsmasq nftset` tự động ép định tuyến qua proxy. Toàn bộ tập GeoIP khu vực (bao gồm `CN`, `IR`, `RU`, `TR`, `TM`, `ID`, `VN`, `BY`) được giải mã trực tiếp từ `geoip.dat` và lưu đệm trong `tmpfs` mà không cần tệp danh sách IP bên ngoài.
- **Kiến trúc DNS chống nhiễu 3 tầng**:
  - **Direct DNS (kèm ECS)** cho tên miền nội địa và tên máy chủ của nút (tự động dùng WAN DNS của nhà mạng hoặc DoH/UDP tùy chỉnh).
  - **Proxy DNS (tuyệt đối không ECS)** cho các tên miền chỉ định qua proxy nhằm bảo vệ địa chỉ IP thật của bạn.
  - **DNS dự phòng (kèm ECS)** cho các tên miền không khớp quy tắc — chuyển đổi linh hoạt giữa cơ chế Danh sách trắng (dự phòng quốc tế) và Danh sách đen (dự phòng nội địa).
  - Tích hợp sẵn **FakeDNS** và cơ chế bảo vệ chống rò rỉ **DNS-Guard**.
- **8 bộ cấu hình khu vực tích hợp & Tự động nhận diện**: Các mẫu định tuyến và DNS sẵn sàng sử dụng cho `🇨🇳 中国大陆`, `🇨🇳 中国大陆 (回国)`, `🇮🇷 ایران`, `🇷🇺 Россия`, `🇹🇲 Türkmenistan`, `🇹🇷 Türkiye`, `🇮🇩 Indonesia`, `🇻🇳 Việt Nam` và `🇧🇾 Беларусь` (mặc định bật Chặn quảng cáo). Sau khi tải `GeoIP` và `GeoSite` ở Chế độ Toàn cục ban đầu, khu vực phù hợp sẽ tự động được nhận diện dựa theo ngôn ngữ giao diện hoặc múi giờ của router.
- **Bảng điều khiển 2×2 hiện đại & Quản lý nút**:
  - Hiển thị trạng thái Xray trực tiếp, RAM/PID/người dùng sandbox, bật/tắt proxy trong suốt chỉ với một cú nhấp, chuyển chế độ & khu vực, cập nhật GeoIP/GeoSite, kiểm tra độ trễ Baidu/Google và tra cứu IP đầu ra Proxy trực tiếp.
  - Trình quản lý đăng ký (Base64 / SIP008 / Clash YAML) hỗ trợ tự động cập nhật theo lịch, lọc tìm kiếm, kiểm tra TCPing hàng loạt 6 luồng đồng thời với `SO_MARK` và **chia sẻ mã QR ngoại tuyến không phụ thuộc thư viện ngoài** cho cả từng nút riêng lẻ lẫn URL đăng ký.
- **Tra cứu định tuyến & IP**: Kiểm tra bất kỳ URL, tên miền hoặc IP nào dựa trên các quy tắc đang hoạt động (`Khớp quy tắc`) và kiểm tra độc lập kết quả phân giải của **Direct DNS** và **Proxy DNS**.
- **Kiểm soát truy cập mạng LAN**: Thiết lập chính sách cho từng thiết bị (Mặc định / Toàn cục / Trực tiếp / Từ chối / Nút proxy chuyên dụng) cùng tính năng gán DHCP tĩnh chỉ với một cú nhấp.
- **Bảo mật Sandbox không cần quyền Root**: Chạy Xray dưới tài khoản người dùng không đặc quyền riêng biệt `xroute` (`uid:534`) thông qua OpenWrt `ujail` với các quyền tối thiểu (`CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`).
- **Tích hợp 9 ngôn ngữ giao diện**: Tiếng Anh (mặc định) cùng 简体中文, فارسی, Русский, Türkmençe, Türkçe, Bahasa Indonesia, Tiếng Việt và Беларуская.

---

## Yêu cầu hệ thống

- OpenWrt 23.05+ / 24.10+ / 25.12+ sử dụng `firewall4` (`nftables`)
- Các gói phụ thuộc: `xray-core`, `kmod-nft-tproxy`, `kmod-nft-socket`, `ucode-mod-digest`, `ucode-mod-socket` (và tùy chọn `conntrack` để xóa kết nối tức thì)

---

## Cài đặt

Tải xuống gói `.apk` (OpenWrt 25.12+) hoặc `.ipk` (OpenWrt 23.05 / 24.10) mới nhất từ trang **Releases** và tải lên thư mục `/tmp/` trên router của bạn.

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

Làm mới trang LuCI trên trình duyệt và mở **Dịch vụ → XRoute**.

---

## Hướng dẫn nhanh

1. **Thêm nút hoặc gói đăng ký**
   - Mở **Trang chủ → Nút & Đăng ký → Cài đặt đăng ký**, dán URL đăng ký của bạn, nhấn **Lưu cài đặt hiện tại**, sau đó nhấn **Cập nhật đăng ký**.
   - Ngoài ra, bạn có thể vào mục **Nút mặc định** và nhấn **Nhập liên kết chia sẻ** (hỗ trợ `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `socks5://`, `http(s)://`).
   - Nhấn **Kích hoạt** trên một nút (hoặc chọn nhiều nút trong **Tùy chọn nút & Proxy** để bật cân bằng tải).

2. **Khởi chạy & Tải GeoData**
   - Khi mới cài đặt chưa có `geoip.dat` / `geosite.dat`, dịch vụ sẽ tự động khởi chạy ở **Chế độ Toàn cục**.
   - Đánh dấu chọn **Proxy trong suốt** để khởi động Xray, sau đó nhấn **Cập nhật** tại mục **GeoIP** và **GeoSite** ở thẻ góc dưới bên phải.
   - Sau khi cả hai tệp tải xong, plugin sẽ tự động nhận diện khu vực từ ngôn ngữ LuCI hoặc múi giờ của router và chuyển sang **Chế độ Proxy**.

3. **Tùy chỉnh Định tuyến & DNS (Tùy chọn)**
   - Vào **Cài đặt định tuyến** để điều chỉnh Direct / Proxy / Fallback DNS, bật **FakeDNS**, hoặc thêm quy tắc tên miền tùy chỉnh (các quy tắc tùy chỉnh mới sẽ tự động được chèn ngay phía trên **Chặn quảng cáo** để được ưu tiên trước các quy tắc cài sẵn).
   - Sử dụng **Tra cứu định tuyến & IP** ở cuối trang Định tuyến để kiểm tra việc khớp quy tắc và đối chiếu kết quả phân giải Direct DNS so với Proxy DNS.

4. **Kiểm soát theo từng thiết bị (Tùy chọn)**
   - Vào **Kiểm soát truy cập** để thiết lập Đi thẳng (Bypass), Proxy toàn cục, Từ chối hoặc Nút proxy chuyên dụng cho từng thiết bị mạng LAN theo địa chỉ MAC/IP.

---

## Giấy phép

[GPL-2.0-only](../LICENSE)
