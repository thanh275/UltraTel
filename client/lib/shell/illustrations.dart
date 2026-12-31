import 'ports.dart';
import 'app.dart' show Artwork;

class Plates implements Artwork {
  @override
  String get screen {
    if (const bool.fromEnvironment('INTERNAL_REVIEW')) {
      final id = Uri.base.queryParameters['scene'];
      if (id != null && RegExp(r'^S(0[1-9]|1[0-9]|20)$').hasMatch(id)) {
        return id;
      }
    }
    return const String.fromEnvironment('SCENE', defaultValue: 'S07');
  }

  @override
  String get language =>
      const String.fromEnvironment('LANGUAGE', defaultValue: 'vi');
  @override
  String get theme =>
      const String.fromEnvironment('THEME', defaultValue: 'light');
  @override
  List<RowView> chats(bool vi) {
    final names = [
      'An Nhiên',
      vi ? 'Nhà mình' : 'Family',
      'Minh Khang',
      vi ? 'Tin nhắn đã lưu' : 'Saved Messages',
      'Hà Linh',
      vi ? 'Cuối tuần' : 'Weekend',
      'Anh Tuấn',
    ];
    final subtitles = vi
        ? [
            'Mình gặp ở bến lúc 7 giờ nhé.',
            'Mẹ: Cả nhà ăn cơm lúc mấy giờ?',
            'Đã gửi một ảnh',
            'Danh sách đồ cần mang',
            'Để mình đặt bàn cho.',
            'Phương: Có ai mang máy ảnh không?',
            'Tin nhắn thoại',
          ]
        : [
            'Let’s meet at the pier at 7.',
            'Mum: When is dinner?',
            'Sent a photo',
            'Packing list',
            'I’ll reserve a table.',
            'Phương: Anyone bringing a camera?',
            'Voice message',
          ];
    return [
      for (int i = 0; i < names.length; i++)
        (
          id: 'plate$i',
          title: names[i],
          kind: i == 1 || i == 5
              ? 'group'
              : i == 3
              ? 'saved'
              : 'direct',
          subtitle: subtitles[i],
          activity: '',
          online: null,
          lastSeen: null,
          memberCount: 0,
          state: i == 4 ? 'seen' : '',
          time: DateTime(2026, 1, 1, 16 - i, 32 - i * 3),
          badge: i == 1
              ? 3
              : i == 2
              ? 1
              : 0,
          revision: 1,
          policyRevision: 1,
          muted: i == 5,
          pinned: i == 0,
          canCall: i != 3,
          canWrite: true,
          canPin: true,
          canTime: true,
        ),
    ];
  }

  @override
  List<LineView> messages(String id, bool vi) {
    if (id != 'plate0') return [];
    final lines = vi
        ? [
            'Mai mình đi chuyến sớm nhé?',
            'Ừ, mình vừa xem giờ tàu.',
            'Chuyến đầu tiên lúc 7 giờ 30.',
            'Vậy mình mang cà phê cho cả hai.',
            'Mình gặp ở bến lúc 7 giờ nhé.',
          ]
        : [
            'Shall we take the early ferry tomorrow?',
            'Yes, I just checked the schedule.',
            'The first boat leaves at 7:30.',
            'I’ll bring coffee for both of us.',
            'Let’s meet at the pier at 7.',
          ];
    return [
      for (int i = 0; i < lines.length; i++)
        (
          id: 'line$i',
          body: lines[i],
          kind: 'text',
          sender: i == 1 || i == 2 ? 'me' : 'An Nhiên',
          state: i == 1 || i == 2 ? 'seen' : '',
          origin: i == 3 ? 'line2' : null,
          excerpt: i == 3 ? lines[2] : null,
          revision: 1,
          mine: i == 1 || i == 2,
          pinned: false,
          removed: false,
          edited: false,
          editable: false,
          canRemoveForAll: false,
          reactionCounts: const <String, int>{},
          sent: DateTime(2026, 1, 1, 16, 20 + i * 3),
        ),
    ];
  }
}
