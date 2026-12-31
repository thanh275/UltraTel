# Development guide

## English

[Tiếng Việt](#tiếng-việt)

### Verify a clean copy

Run `python3 -IB tools/check_source.py` from the repository root **before** installing dependencies. It checks file hashes and local Go references. A successful check prints the number of verified application files. CI runs the same command on push and pull requests to main.

### Prepare a separate working copy

| Area | Requirements | Entry point |
| --- | --- | --- |
| Client | A Flutter SDK with Dart 3.13 or newer in the 3.x series. The source was analyzed with Flutter 3.50.2. | [main.dart](../client/lib/main.dart) |
| Service | Go 1.26 for the host. Keep the sibling modules together. | [host command](../service/MAIN-2812/host/cmd/ultratel/main.go) |
| Native library | Rust 1.91 or later, Cargo and the target platform toolchain. | [crate manifest](../client/native/mls/Cargo.toml) |

For local development with an approved package source, open `client` in a Flutter-capable IDE. Use `flutter pub get` there and `dart analyze lib` for static feedback. Review dependency changes against [pubspec.lock](../client/pubspec.lock). Use Android SDK tools for Android, Xcode for Apple platforms and a Windows toolchain for Windows. These are setup instructions. No device run or build is claimed.

### Launch boundaries

- The installed application enters through `startInstalled` with a matching platform installation. A direct invocation of `main` without the installation cannot sign in. The offline artwork entry points do not establish a live session.
- The Go host expects trusted registration and provisioning from a platform supervisor. Exit 78 indicates unavailable or invalid provisioning. Obtain an authorized development installation before running a connected application.
- [The RTC sample](../service/MAIN-2812/ops/rtc/livekit.yaml) is for offline review only. Keep provider configuration, personal data, certificates and keys outside the checkout. Operations scripts that depend on internal orchestration tools are reference sources here.

### Troubleshooting

If the inventory differs, compare a fresh checkout with your working copy. Package caches and generated files under the source paths are reported as extra files. If a Go replacement cannot be resolved, restore the entire [service directory](../service/MAIN-2812) from one version. Preserve the file names and capitalization. A working toolchain alone does not establish application readiness.

## Tiếng Việt

[English](#english)

### Kiểm tra bản sạch

Chạy `python3 -IB tools/check_source.py` từ thư mục gốc **trước** khi cài phụ thuộc. Công cụ đối chiếu mã băm và tham chiếu Go nội bộ, sau đó in số tệp đạt. CI chạy cùng lệnh với các lần đẩy mã và đề xuất thay đổi vào main.

### Chuẩn bị bản làm việc riêng

| Thành phần | Yêu cầu | Điểm vào |
| --- | --- | --- |
| Ứng dụng | Flutter đi cùng Dart từ 3.13 đến trước 4.0. Đã phân tích nguồn với Flutter 3.50.2. | [main.dart](../client/lib/main.dart) |
| Dịch vụ | Go 1.26 cho host. Giữ nguyên các mô-đun cạnh nhau. | [Lệnh host](../service/MAIN-2812/host/cmd/ultratel/main.go) |
| Thư viện native | Rust từ 1.91, Cargo và công cụ của nền tảng đích. | [Khai báo thư viện](../client/native/mls/Cargo.toml) |

Khi có nguồn gói được phép, mở `client` trong IDE hỗ trợ Flutter. Dùng `flutter pub get` ở đó và `dart analyze lib` để phân tích tĩnh. So thay đổi phụ thuộc với [pubspec.lock](../client/pubspec.lock). Android dùng Android SDK, các nền tảng Apple dùng Xcode và Windows cần bộ công cụ riêng. Đây là hướng dẫn thiết lập. Bản này chưa được build hoặc chạy trên thiết bị.

### Điều kiện khởi động

- Bản đã cài vào qua `startInstalled` với dữ liệu cài đặt khớp nền tảng. Gọi trực tiếp `main` khi thiếu dữ liệu này sẽ chưa thể đăng nhập. Điểm vào minh họa ngoại tuyến không tạo phiên thật.
- Host Go cần đăng ký và cấu hình tin cậy từ bộ giám sát nền tảng. Mã thoát 78 cho biết thiếu hoặc sai điều kiện cấp phát. Cần bản cài dành cho phát triển được cho phép trước khi kết nối.
- [Mẫu RTC](../service/MAIN-2812/ops/rtc/livekit.yaml) chỉ để đọc ngoại tuyến. Để cấu hình dịch vụ, dữ liệu cá nhân, chứng thư và khóa ngoài kho. Các mã vận hành cần công cụ điều phối nội bộ chỉ để tham khảo trong bản này.

### Xử lý sự cố

Nếu danh mục lệch, so với bản tải mới. Công cụ sẽ báo tệp sinh ra và cache nằm dưới các thư mục nguồn. Nếu Go không tìm thấy mô-đun nội bộ, khôi phục nguyên [thư mục dịch vụ](../service/MAIN-2812) cùng phiên bản. Giữ đúng chữ hoa và chữ thường. Cài đặt được bộ công cụ chưa xác nhận ứng dụng sẵn sàng.
