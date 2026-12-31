import '../chat/session.dart';
import '../sync/cursor.dart' show Visibility;

// @G1d G1a
final class Preview {
  final String preview;
  final int version;
  const Preview(this.preview, this.version);
}

final class GroupReply {
  final String receipt, state;
  const GroupReply(this.receipt, this.state);
}

final class GroupsController {
  final ChatSession session;
  final void Function(String group) dropRoom;
  int _stamp = 0;
  GroupsController(this.session, this.dropRoom) {
    session.attach(invalidate);
  }
  Future<Object?> create(String profile, String id) => profile.isEmpty
      ? Future.value()
      : session.submit<Object>('createGroup', {'profile': profile}, id: id);
  Future<Preview?> preview(String group, String invitation) async {
    if (group.isEmpty || invitation.isEmpty) return null;
    final ticket = _stamp, epoch = session.epoch;
    final transport = session.transport;
    if (transport is! Visibility) return null;
    final rights = transport as Visibility;
    final int gen;
    try {
      if (!session.open || ticket != _stamp || epoch != session.epoch) return null;
      gen = rights.generation;
    } catch (_) {
      return null;
    }
    bool live() => session.open && gen == rights.generation && session.open &&
        gen == rights.generation &&
        identical(transport, session.transport) && ticket == _stamp && epoch == session.epoch;
    try {
      if (!live()) return null;
      final x = await session.submit<Preview>('previewGroup', {
        'group': group,
        'invitation': invitation,
      }, write: false);
      return live() ? x : null;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  String? invitationPath({
    required bool mayInvite,
    required bool mayAddDirectly,
    required bool mayShare,
  }) {
    if (!session.open || !mayInvite) return null;
    if (mayAddDirectly) return 'direct';
    return mayShare ? 'share' : null;
  }

  Future<GroupReply?> join(
    String group,
    int version,
    String channel,
    String id, {
    String? invitation,
    String? target,
  }) async {
    final byLink = const {'link', 'qr', 'share'}.contains(channel);
    if (group.isEmpty ||
        version <= 0 ||
        !byLink &&
            !const {
              'contact',
              'phone',
              'username',
              'approve',
              'reject',
            }.contains(channel))
      return null;
    if (byLink ? (invitation ?? '').isEmpty : (target ?? '').isEmpty)
      return null;
    final ticket = _stamp;
    final response = await session.submit<GroupReply>('joinGroup', {
      'group': group,
      'version': version,
      'channel': channel,
      if (byLink) 'invitation': invitation! else 'target': target!,
    }, id: id);
    return ticket == _stamp ? response : null;
  }

  // @G1d G1b G1c
  static const durations = [
    Duration(minutes: 5),
    Duration(minutes: 30),
    Duration(hours: 1),
    Duration(days: 1),
    Duration(days: 7),
    Duration.zero,
  ];
  static const switches = {
    'text',
    'image',
    'video',
    'file',
    'voice',
    'link',
    'emoji',
    'poll',
    'call',
    'invite',
    'adminsOnly',
  };
  static bool visible(String role, String action, {String? targetRole}) {
    if (!const {'owner', 'deputy', 'member'}.contains(role)) return false;
    if (action == 'leave') return true;
    if (role == 'member') return false;
    if (const {'mute', 'unmute', 'ban', 'unban', 'remove'}.contains(action))
      return targetRole == 'member' ||
          role == 'owner' && targetRole == 'deputy';
    if (const {
      'pin',
      'rename',
      'avatar',
      'description',
      'timer',
      'rotate',
    }.contains(action))
      return true;
    return role == 'owner' &&
        const {
          'policy',
          'approval',
          'history',
          'promote',
          'demote',
          'transfer',
          'disband',
          'clear',
        }.contains(action);
  }

  Future<Object?> action(
    String group,
    int version,
    String role,
    String op,
    String id, {
    String? target,
    String? targetRole,
    String? value,
    bool? enabled,
    String? setting,
    bool confirmed = false,
  }) async {
    if (!visible(role, op, targetRole: targetRole) ||
        group.isEmpty ||
        version <= 0 ||
        op == 'disband' && !confirmed)
      return null;
    if (const {
          'mute',
          'unmute',
          'ban',
          'unban',
          'remove',
          'promote',
          'demote',
          'transfer',
        }.contains(op) &&
        (target ?? '').isEmpty)
      return null;
    final duration = int.tryParse(value ?? '') ?? -1;
    if (op == 'mute' && (duration < 0 || duration > 9223372036)) return null;
    if (const {'policy', 'history', 'approval'}.contains(op) && enabled == null)
      return null;
    if (op == 'policy' && !switches.contains(setting)) return null;
    if (const {
          'rename',
          'avatar',
          'description',
          'pin',
          'timer',
        }.contains(op) &&
        (value ?? '').isEmpty)
      return null;
    final ticket = _stamp;
    final response = await session.submit<Object>('groupAction', {
      'group': group,
      'version': version,
      'action': op,
      if (target != null) 'target': target,
      if (op == 'mute') 'durationSeconds': duration,
      if (enabled != null) 'enabled': enabled,
      if (op == 'policy') 'setting': setting!,
      if (value != null && op != 'mute') 'value': value,
      if (op == 'disband') 'confirmed': true,
    }, id: id);
    if (ticket != _stamp) return null;
    if (response != null) changed(group);
    return response;
  }

  void changed(String group) {
    ++_stamp;
    dropRoom(group);
  }

  void invalidate() {
    ++_stamp;
  }

  void dispose() {
    session.detach(invalidate);
    invalidate();
  }

  String? line(String event, String name, {String duration = ''}) {
    if (!session.open) return null;
    return switch (event) {
      'created' => '$name đã tạo nhóm.',
      'joined' => '$name đã tham gia nhóm.',
      'left' => '$name đã rời nhóm.',
      'removed' => '$name đã bị loại khỏi nhóm.',
      'promoted' => '$name đã được bổ nhiệm làm phó nhóm.',
      'avatar' => '$name đã thay đổi ảnh đại diện.',
      'pin' => '$name đã ghim một tin nhắn.',
      'timer' =>
        duration.isEmpty
            ? 'Chế độ tự động xóa đã tắt.'
            : 'Chế độ tự động xóa tin nhắn sau $duration đã được bật.',
      'deleted' => '$name đã xóa tài khoản.',
      'transferred' => 'Quyền chủ nhóm đã được chuyển cho $name.',
      _ => null,
    };
  }
}
