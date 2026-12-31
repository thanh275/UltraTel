# Source map

## English

[Tiếng Việt](#tiếng-việt)

![Repository structure](source-layout.svg)

The diagram shows where to read the code. It does not represent a measured network trace. Start with the UI action, locate the interface it calls, then follow the service and storage boundary. Inspect the [file inventory](../SOURCE.sha256) for exact paths.

| Start here | Follow the behavior |
| --- | --- |
| [Client entry](../client/lib/main.dart) | [Assembly](../client/lib/assembly.dart), platform installation and the [application shell](../client/lib/shell/app.dart) |
| [Conversation](../client/lib/shell/thread.dart) | [Composer](../client/lib/shell/composer.dart), [search](../client/lib/shell/search.dart) and [message controls](../client/lib/messages/controller.dart) |
| [Feature screens](../client/lib/features) | [Attachment selection](../client/lib/features/upload.dart), [library](../client/lib/features/library.dart), [calls](../client/lib/features/calls.dart), [history](../client/lib/features/history.dart) |
| [Native library](../client/native/mls/src) | Start at [lib.rs](../client/native/mls/src/lib.rs). The platform integrations require separate review. |
| [Service host](../service/MAIN-2812/host) | [Domain implementation](../service/MAIN-2812/server/internal), [runtime](../service/MAIN-2812/M5-V05/runtime), [delivery](../service/MAIN-2812/M5-V06/delivery), [inbox](../service/MAIN-2812/M5-V07/inbox) and [measurement](../service/MAIN-2812/M5-V21/measure) |
| [Operational references](../service/MAIN-2812/ops) | [Setup requirements](DEVELOPMENT.md) and [remaining work](ROADMAP.md) |

The public tree contains 312 client files and 567 service files. Some folders have historical version names. They are linked by the [Go module manifest](../service/MAIN-2812/host/go.mod) and must travel together.

## Tiếng Việt

[English](#english)

![Cấu trúc mã nguồn](source-layout.svg)

Sơ đồ chỉ vị trí đọc mã. Chưa có bằng chứng lưu lượng mạng thực tế. Hãy bắt đầu từ thao tác trên giao diện, tìm giao diện lập trình được gọi rồi lần đến dịch vụ và lưu trữ. Tra đường dẫn trong [danh mục tệp](../SOURCE.sha256).

| Điểm bắt đầu | Phần liên quan |
| --- | --- |
| [Khởi động ứng dụng](../client/lib/main.dart) | [Ghép thành phần](../client/lib/assembly.dart), cài đặt theo nền tảng và [khung ứng dụng](../client/lib/shell/app.dart) |
| [Hội thoại](../client/lib/shell/thread.dart) | [Soạn tin](../client/lib/shell/composer.dart), [tìm kiếm](../client/lib/shell/search.dart), [điều khiển tin](../client/lib/messages/controller.dart) |
| [Màn hình tính năng](../client/lib/features) | [Chọn tệp](../client/lib/features/upload.dart), [kho](../client/lib/features/library.dart), [gọi](../client/lib/features/calls.dart), [lịch sử](../client/lib/features/history.dart) |
| [Thư viện native](../client/native/mls/src) | Bắt đầu tại [lib.rs](../client/native/mls/src/lib.rs). Tích hợp nền tảng cần rà riêng. |
| [Host dịch vụ](../service/MAIN-2812/host) | [Nghiệp vụ](../service/MAIN-2812/server/internal), [runtime](../service/MAIN-2812/M5-V05/runtime), [giao nhận](../service/MAIN-2812/M5-V06/delivery), [hộp thư](../service/MAIN-2812/M5-V07/inbox) và [đo lường](../service/MAIN-2812/M5-V21/measure) |
| [Mã vận hành tham khảo](../service/MAIN-2812/ops) | [Điều kiện thiết lập](DEVELOPMENT.md#tiếng-việt) và [việc còn lại](ROADMAP.md#tiếng-việt) |

Cây nguồn công khai có 312 tệp client và 567 tệp dịch vụ. Một số thư mục mang tên phiên bản cũ vẫn được tham chiếu trong [cấu hình Go](../service/MAIN-2812/host/go.mod). Cần giữ chúng cùng nhau.
