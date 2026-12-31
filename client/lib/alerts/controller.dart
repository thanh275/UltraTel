import '../chat/session.dart';

enum AlertKind { direct, group, call, joined, reply, reaction, mention }

enum MutePeriod { oneHour, eightHours, day, week, month, forever, custom }

final class AlertController {
  final ChatSession session;
  AlertController(this.session) {
    session.attach(() { _registration = null; });
  }
  int _targets = 0, _preferences = 0;

  void invalidateWrites({required bool targets, required bool preferences}) {
    if (targets) ++_targets;
    if (preferences) ++_preferences;
  }
  String? deliverAlert(
    String kind, {
    required bool authorized,
    required String locale,
    String? caller,
  }) {
    if (!authorized) return null;
    if (kind == 'ring') {
      final epoch = session.epoch;
      return session.gate.canRing && session.epoch == epoch ? caller : null;
    }
    if (kind != 'new_message') return null;
    return locale == 'vi' ? 'Bạn có tin nhắn mới' : 'New message';
  }

  bool get canAnswer => session.gate.canAnswer;
  bool get canReplyToOfficial => false;
  bool _current(int epoch) {
    if (session.epoch != epoch) return false;
    try {
      return session.open && session.epoch == epoch;
    } catch (_) {
      if (session.epoch != epoch) return false;
      rethrow;
    }
  }

  Future<T?> _submit<T extends Object>(
    String op,
    Map<String, Object>? Function() prepare, {
    String? id,
    bool write = true,
    T Function(T)? normalize,
    int? afterRevision,
  }) async {
    final epoch = session.epoch;
    final retained = session.gate.bindReadTurn();
    final target = op == 'bindTarget';
    final turn = !write ? 0 : (target ? ++_targets : ++_preferences);
    bool owns() => retained() && epoch == session.epoch &&
        (!write || turn == (target ? _targets : _preferences));
    bool live() => owns() && _current(epoch) && owns();
    try {
      if (!live() || afterRevision != null && afterRevision < 0) return null;
      final fields = prepare();
      if (fields == null || !live() || write && (id == null || id.isEmpty)) return null;
      final frozen = Map<String, Object>.unmodifiable(fields);
      final result = await session.withSession<({T? value})>((stamp) async {
        if (!stamp.valid || !owns()) return (value: null);
        if (afterRevision != null) {
          if (op != 'alertSettings' && op != 'bindTarget') return (value: null);
          final raw = await session.transport.request<Object>(stamp, op, frozen, id);
          if (!owns()) return (value: null);
          final next = ChatSession.m2WriteRevision(raw);
          if (next == null || next != afterRevision + 1 || next is! T || !owns()) {
            return (value: null);
          }
          return (value: next as T);
        }
        return (value: await session.transport.request<T>(stamp, op, frozen, id));
      });
      final value = result?.value;
      if (value == null || !live()) return null;
      if (afterRevision != null && (value is! int || value <= afterRevision)) return null;
      if (normalize == null) return value;
      final normalized = normalize(value);
      return live() ? normalized : null;
    } catch (_) {
      if (!owns()) return null;
      try {
        if (!live()) return null;
      } catch (_) {
        if (!owns()) return null;
      }
      rethrow;
    }
  }

  // Best effort, after an authorized sync. Never manufacture a target or
  // interpret an absent source as a request to disable notifications.
  Object? _registration;
  Future<void> reconcileTarget() async {
    final source = session.transport;
    if (source is! DeviceTargets || _registration != null) return;
    final owner = Object(), epoch = session.epoch;
    final retained = session.gate.bindReadTurn();
    _registration = owner;
    try {
      await session.withSession<bool>((stamp) async {
        if (!retained() || epoch != session.epoch) return false;
        final target = source.pendingTarget(stamp);
        if (target == null || target.revision < 0 || target.operation.isEmpty) return false;
        bool current() => identical(_registration, owner) && retained() &&
            epoch == session.epoch && target.current() && retained() && epoch == session.epoch;
        if (!current()) return false;
        final next = await bindTarget(target.platform, target.environment,
            target.handle, target.revision, target.operation);
        return next != null && next == target.revision + 1 && current() && target.record(next);
      });
    } catch (_) {
      // Only a matching durable device commit may retire the pending change.
    } finally {
      if (identical(_registration, owner)) _registration = null;
    }
  }

  Future<int?> bindTarget(
    String platform,
    String environment,
    String? handle,
    int revision,
    String id,
  ) {
    return _submit<int>('bindTarget', () {
      if (platform.isEmpty || environment.isEmpty || handle == '') return null;
      return {
        'platform': platform,
        'environment': environment,
        if (handle != null) 'push_handle': handle,
        'enabled': handle != null,
        'revision': revision,
      };
    }, id: id, afterRevision: revision);
  }

  DateTime? muteDeadline(
    MutePeriod period,
    DateTime trusted, {
    DateTime? custom,
  }) {
    final now = trusted.toUtc();
    switch (period) {
      case MutePeriod.oneHour:
        return now.add(const Duration(hours: 1));
      case MutePeriod.eightHours:
        return now.add(const Duration(hours: 8));
      case MutePeriod.day:
        return now.add(const Duration(days: 1));
      case MutePeriod.week:
        return now.add(const Duration(days: 7));
      case MutePeriod.month:
        final last = DateTime.utc(now.year, now.month + 2, 0).day;
        return DateTime.utc(
          now.year,
          now.month + 1,
          now.day > last ? last : now.day,
          now.hour,
          now.minute,
          now.second,
          now.millisecond,
          now.microsecond,
        );
      case MutePeriod.forever:
        return null;
      case MutePeriod.custom:
        if (custom == null || !custom.isAfter(now))
          throw ArgumentError('mute_until');
        return custom.toUtc();
    }
  }

  Future<int?> save(
    Set<AlertKind> kinds,
    bool sound,
    bool vibrate,
    bool badge,
    String tone,
    String ring,
    Set<String> builtIn,
    int revision,
    String operation, {
    String? room,
    DateTime? until,
    bool mentions = true,
    bool replies = true,
    bool unmute = false,
  }) {
    return _submit<int>('alertSettings', () {
      if (room == '' ||
          room == null && (until != null || unmute) ||
          unmute && until != null)
        return null;
      if (!builtIn.contains(tone) || !builtIn.contains(ring)) return null;
      return {
        'kinds': kinds.map((i) => i.name).toList(),
        'sound': sound,
        'vibrate': vibrate,
        'badge': badge,
        'tone': tone,
        'ring': ring,
        'revision': revision,
        if (room != null) 'chat': room,
        if (room != null)
          'mute': unmute
              ? 'off'
              : until == null
              ? 'forever'
              : 'timed',
        if (until != null) 'mute_until': until.toUtc().toIso8601String(),
        'mentions': mentions,
        'replies': replies,
      };
    }, id: operation, afterRevision: revision);
  }

  Future<List<String>?> openOfficial({String? cursor}) {
    return _submit<List<String>>(
      'officialFeed',
      () => {if (cursor != null) 'cursor': cursor},
      write: false,
      normalize: (refs) => refs.toSet().toList(),
    );
  }
}
