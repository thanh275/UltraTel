class Copy {
  final bool vi;
  const Copy(this.vi);
  String call(String viText, String enText) => vi ? viText : enText;
  List<String> get tabs => vi
      ? ['Danh bạ', 'Cuộc gọi', 'Chat', 'Cài đặt']
      : ['Contacts', 'Calls', 'Chats', 'Settings'];
  String get retry => call('Thử lại', 'Retry');
  String get cancel => call('Hủy', 'Cancel');
  String get back => call('Quay lại', 'Back');
  String get save => call('Lưu', 'Save');
  String get close => call('Đóng', 'Close');
  String get empty => call('Chưa có dữ liệu', 'No data yet');
  String get search => call('Tìm kiếm', 'Search');
  String get confirm => call('Xác nhận', 'Confirm');
  String get unavailable => call(
    'Chưa thể kết nối an toàn. Vui lòng thử lại.',
    'A secure connection is unavailable. Please retry.',
  );
  String get denied => call(
    'Quyền đã thay đổi. Hãy tải lại.',
    'Access has changed. Reload to continue.',
  );
  String get offline => call('Mất kết nối', 'Offline');
  String get lock => call('Khóa ngay', 'Lock now');
  String get sample =>
      call('Bản minh họa · Không gửi dữ liệu', 'Illustration · No data sent');
  String get update => call('Cập nhật', 'Update');
  String get saved => call('Tin nhắn đã lưu', 'Saved Messages');
  String get deleted =>
      call('Tin nhắn này đã bị xóa', 'This message was deleted');
  String get peerRestart => call(
    'Người dùng này đã xóa tài khoản và bắt đầu lại.',
    'This user deleted their account and started over.',
  );
  String groupNotice(String kind, String sender) {
    final name = sender.trim();
    final member = name.isEmpty ? call('Một thành viên', 'A member') : name;
    return switch (kind) {
      'group.created' => call('$member đã tạo nhóm.', '$member created the group.'),
      'group.joined' => call('$member đã tham gia nhóm.', '$member joined the group.'),
      'group.left' => call('$member đã rời nhóm.', '$member left the group.'),
      'group.deleted' => call(
        '$member đã xóa tài khoản.',
        '$member deleted their account.',
      ),
      'group.transferred' => call(
        'Quyền chủ nhóm đã được chuyển cho ${name.isEmpty ? 'một thành viên' : name}.',
        'Group ownership was transferred to ${name.isEmpty ? 'a member' : name}.',
      ),
      'group.promoted' => call(
        '$member được bổ nhiệm làm phó nhóm.',
        '$member was appointed as group deputy.',
      ),
      'group.avatar' => call(
        '$member đã thay đổi ảnh đại diện nhóm.',
        '$member changed the group photo.',
      ),
      'group.pin' => call(
        '$member đã ghim một tin nhắn.',
        '$member pinned a message.',
      ),
      'group.timer' => call(
        '$member đã thay đổi cài đặt tự động xóa tin nhắn.',
        '$member changed the message auto-delete settings.',
      ),
      _ => call('Nhóm đã được cập nhật.', 'The group was updated.'),
    };
  }

  String action(String key) => switch (key) {
    'pin' => call('Ghim', 'Pin'),
    'unpin' => call('Bỏ ghim', 'Unpin'),
    'mute' => call('Tắt thông báo', 'Mute'),
    'unmute' => call('Bật thông báo', 'Unmute'),
    'read' => call('Đánh dấu đã đọc', 'Mark as read'),
    'unread' => call('Đánh dấu chưa đọc', 'Mark as unread'),
    'delete' => call('Xóa', 'Delete'),
    'clear' => call('Xóa lịch sử', 'Clear history'),
    'block' => call('Chặn', 'Block'),
    'select' => call('Chọn nhiều', 'Select multiple'),
    'reaction' => call('Cảm xúc', 'React'),
    'reply' => call('Trả lời', 'Reply'),
    'copy' => call('Sao chép', 'Copy'),
    'forward' => call('Chuyển tiếp', 'Forward'),
    'edit' => call('Chỉnh sửa', 'Edit'),
    'save' => save,
    'details' => call('Chi tiết', 'Details'),
    'sending' => call('Đang gửi', 'Sending'),
    'delivered' => call('Đã nhận', 'Delivered'),
    'accepted' => call('Đã gửi', 'Sent'),
    'seen' => call('Đã đọc', 'Read'),
    'failed' => call('Gửi thất bại', 'Failed'),
    'text' => call('Văn bản', 'Text'),
    'image' => call('Ảnh', 'Photo'),
    'file' => call('Tệp', 'File'),
    'voice' => call('Tin nhắn thoại', 'Voice message'),
    'video' => 'Video',
    'phone' => call('Số điện thoại', 'Phone number'),
    'username' => call('Tên người dùng', 'Username'),
    'avatar' => call('Ảnh đại diện', 'Profile photo'),
    'bio' => call('Tiểu sử', 'Bio'),
    'online' => call('Trực tuyến', 'Online'),
    'last_seen' => call('Lần cuối', 'Last seen'),
    'receipts' => call('Đã đọc', 'Read receipts'),
    'message' => call('Nhắn tin', 'Messages'),
    'call' => call('Cuộc gọi', 'Calls'),
    'group' => call('Nhóm', 'Groups'),
    'direct' => call('Tin riêng', 'Direct messages'),
    'joined' => call('Liên hệ mới tham gia', 'Contact joined'),
    'mention' => call('Nhắc tên', 'Mentions'),
    'system' => call('Theo hệ thống', 'System'),
    'light' => call('Sáng', 'Light'),
    'dark' => call('Tối', 'Dark'),
    'emoji' => 'Emoji',
    'location' => call('Vị trí', 'Location'),
    'contact' => call('Liên hệ', 'Contact'),
    'poll' => call('Bình chọn', 'Poll'),
    _ => call('Khác', 'Other'),
  };
}
