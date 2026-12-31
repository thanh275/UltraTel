# Contributing to UltraTel

## English

[Tiếng Việt](#tiếng-việt)

Start with the [source map](docs/SOURCE_MAP.md) and [open work](docs/ROADMAP.md). Discuss changes in scope before implementation. Keep each pull request focused and explain user-visible behavior, the affected files and the evidence you have.

1. Start from a clean checkout. Run `python3 -IB tools/check_source.py` before making changes.
2. Review the staged diff with `git diff --cached --check` and inspect every changed file. Exclude local settings, private data, signing assets, build output and dependency caches.
3. For a reviewed application change, update only the affected entries in [SOURCE.sha256](SOURCE.sha256) using the SHA-256 of each file's exact bytes, followed by two spaces and its relative path. Keep entries sorted. Retire entries only with corresponding file removals.
4. Recheck the inventory in a clean checkout. List the checks you actually ran and any missing platform evidence. Use synthetic examples. Report security concerns privately as described in [SECURITY.md](SECURITY.md).

Please follow the [code of conduct](CODE_OF_CONDUCT.md).

## Tiếng Việt

[English](#english)

Bắt đầu từ [bản đồ nguồn](docs/SOURCE_MAP.md#tiếng-việt) và [công việc còn lại](docs/ROADMAP.md#tiếng-việt). Thống nhất trước khi thay đổi phạm vi. Mỗi đề xuất nên tập trung vào một việc, nêu tác động đối với người dùng, tệp liên quan và bằng chứng.

1. Bắt đầu với bản tải sạch. Chạy `python3 -IB tools/check_source.py` trước khi sửa.
2. Dùng `git diff --cached --check` và kiểm tra từng tệp thay đổi. Loại cấu hình máy, dữ liệu riêng, tài sản ký, đầu ra biên dịch và cache.
3. Sau khi duyệt thay đổi mã, chỉ cập nhật dòng liên quan trong [SOURCE.sha256](SOURCE.sha256). Mỗi dòng gồm SHA-256 của đúng nội dung tệp, hai dấu cách và đường dẫn tương đối. Giữ thứ tự sắp xếp. Chỉ xóa dòng khi xóa tệp tương ứng.
4. Đối chiếu lại trên bản tải sạch. Nêu rõ kiểm tra đã chạy và bằng chứng còn thiếu theo nền tảng. Dùng dữ liệu giả lập. Báo vấn đề bảo mật qua kênh riêng theo [SECURITY.md](SECURITY.md#tiếng-việt).

Vui lòng tuân thủ [quy tắc ứng xử](CODE_OF_CONDUCT.md#tiếng-việt).
