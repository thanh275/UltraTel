# UltraTel

## English

[Tiếng Việt](#tiếng-việt)

<img src="client/web/icons/Icon-192.png" alt="UltraTel" width="76" height="76">

UltraTel is a messaging and calling project with a Flutter client, a native Rust library and Go services. This **0.5.0+5 source preview** includes work on one-to-one and group conversations, polls, local search, voice messages, file sharing and calls. The client targets Android, iOS, macOS, Windows and the web.

### Work still required

1. **Complete sign-in and session recovery.** Finish device enrollment, account recovery boundaries and consistent session behavior across devices. Confirm the account restart flow independently.
2. **Connect messaging across devices.** Reconcile pending, delivered, read and failed messages. Check retry behavior, group receipts, drafts and searches against the approved requirements.
3. **Complete media and call integration.** Connect recording measurements and playback progress, finish attachment previews, and verify camera, audio routing, call invitations and picture-in-picture behavior.
4. **Complete service integration and independent review.** Verify storage, notifications, backup and restore, audit evidence and platform-specific installation using controlled environments.
5. **Run a full acceptance round.** Review every target, record all failures, then plan fixes against the source map. Prepare the website and illustrated guides from the final reviewed UI.

The app has not been built or tested for this snapshot. There are no production credentials, signed installation bundles or deployable binaries here. The archive alone cannot sign in to a live service. See the [implementation plan](docs/ROADMAP.md) for completion criteria.

### Start with the source

Install Git and Python 3.10 or later. Use a clean checkout for the inventory check.

```sh
git clone https://github.com/thanh275/UltraTel.git
cd UltraTel
python3 -IB tools/check_source.py
```

The check reads 879 application files and verifies local Go module links. It uses the Python standard library and does not start any client or service. For GitHub's source archive, extract it first and run the last command in the extracted directory.

- [Source map and illustrated reading guide](docs/SOURCE_MAP.md)
- [Setup, entry points and troubleshooting](docs/DEVELOPMENT.md)
- [Release notes](CHANGELOG.md) · [Contribution guide](CONTRIBUTING.md) · [Reporting a concern](SECURITY.md)

![Source layout, not a running application](docs/source-layout.svg)

### License

Original project source is available under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for credits. The license does not provide access to live infrastructure or grant rights to use the project's branding.

### Support the project

[Ko-fi](https://ko-fi.com/thanh2705) · [Donate.io.vn](https://donate.io.vn/nguyen-phuoc-thanh)

## Tiếng Việt

[English](#english)

UltraTel là dự án nhắn tin và gọi điện với ứng dụng Flutter, thư viện Rust và các dịch vụ Go. **Bản mã nguồn 0.5.0+5** có các phần về trò chuyện riêng, nhóm, bình chọn, tìm kiếm, tin nhắn thoại, chia sẻ tệp và cuộc gọi. Ứng dụng hướng tới Android, iOS, macOS, Windows và Web.

### Công việc còn lại

1. **Hoàn thiện đăng nhập và khôi phục phiên.** Nối đăng ký thiết bị, đối chiếu giới hạn khôi phục tài khoản, bảo đảm trạng thái phiên nhất quán và kiểm tra độc lập luồng bắt đầu lại.
2. **Đồng bộ tin nhắn giữa các thiết bị.** Đối soát tin đang gửi, đã giao, đã đọc và thất bại. Kiểm tra gửi lại, biên nhận nhóm, tin nháp và tìm kiếm theo yêu cầu đã duyệt.
3. **Hoàn thiện media và cuộc gọi.** Nối số đo ghi âm, tiến độ phát và xem trước tệp. Xác nhận camera, đường âm thanh, lời mời gọi và chế độ hình trong hình.
4. **Hoàn thiện dịch vụ và thẩm định độc lập.** Xác minh kho lưu trữ, thông báo, sao lưu, phục hồi, bằng chứng kiểm toán và quy trình cài đặt từng nền tảng trong môi trường có kiểm soát.
5. **Nghiệm thu toàn ứng dụng.** Kiểm tra tất cả nền tảng, ghi nhận toàn bộ lỗi rồi lập kế hoạch sửa theo bản đồ nguồn. Làm website và hướng dẫn có ảnh từ giao diện cuối đã duyệt.

Bản này chưa được build hoặc kiểm thử ứng dụng. Kho mã không cung cấp thông tin truy cập production, gói cài đặt đã ký hay bản chạy để triển khai. Chỉ tải mã về sẽ chưa thể đăng nhập dịch vụ thật. Xem [kế hoạch hoàn thiện](docs/ROADMAP.md#tiếng-việt) để biết điều kiện nghiệm thu.

### Bắt đầu đọc mã

Cài Git và Python 3.10 trở lên. Kiểm tra danh mục trên bản tải sạch.

```sh
git clone https://github.com/thanh275/UltraTel.git
cd UltraTel
python3 -IB tools/check_source.py
```

Lệnh cuối kiểm tra 879 tệp ứng dụng và đường dẫn nội bộ giữa các mô-đun Go. Lệnh chỉ dùng thư viện chuẩn Python, không khởi động ứng dụng hoặc dịch vụ. Nếu tải mã dạng ZIP, giải nén và chạy lệnh cuối trong thư mục vừa giải nén.

- [Bản đồ nguồn và sơ đồ hướng dẫn đọc](docs/SOURCE_MAP.md#tiếng-việt)
- [Thiết lập, điểm vào và xử lý sự cố](docs/DEVELOPMENT.md#tiếng-việt)
- [Thay đổi](CHANGELOG.md#tiếng-việt) · [Đóng góp](CONTRIBUTING.md#tiếng-việt) · [Báo vấn đề bảo mật](SECURITY.md#tiếng-việt)

![Sơ đồ mã nguồn, không phải ảnh ứng dụng đang chạy](docs/source-layout.svg)

### Giấy phép

Mã gốc của dự án được công bố theo [Apache License 2.0](LICENSE). Xem [NOTICE](NOTICE) để biết thông tin ghi nhận. Giấy phép không cấp quyền truy cập hạ tầng thật hay quyền sử dụng thương hiệu của dự án.

### Ủng hộ dự án

[Ko-fi](https://ko-fi.com/thanh2705) · [Donate.io.vn](https://donate.io.vn/nguyen-phuoc-thanh)
