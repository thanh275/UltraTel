import 'dart:typed_data';

import '../access/controller.dart';

// A request object stays in RAM. The adapter binds id to canonical bytes and
// must not place private content, handles or search terms in logs.
abstract interface class ChatTransport {
  Future<T> request<T>(
    Stamp scope,
    String operation,
    Map<String, Object> fields,
    String? id,
  );
  void cancelAll();
}

final class ChatSession {
  final AccessController gate;
  final ChatTransport transport;
  final Set<void Function()> _cleaners = {};
  int _epoch = 0;
  ChatSession(this.gate, this.transport);
  bool get open => gate.canRead;
  int get epoch => _epoch;
  void attach(void Function() drop) {
    _cleaners.add(drop);
  }

  void detach(void Function() drop) {
    _cleaners.remove(drop);
  }

  void invalidate() {
    ++_epoch;
    try {
      transport.cancelAll();
    } finally {
      for (final f in _cleaners.toList()) {
        try {
          f();
        } catch (_) {
          continue;
        }
      }
    }
  }

  Future<T?> withSession<T extends Object>(
    Future<T> Function(Stamp) fetch, {
    void Function(T)? discard,
  }) async {
    final retained = gate.bindReadTurn();
    final start = _epoch;
    if (!retained() || !open || !retained() || start != _epoch) return null;
    T? accepted;
    await gate.read<T>(fetch, (value) {
      if (start == _epoch && open && retained() && start == _epoch) {
        accepted = value;
      } else {
        discard?.call(value);
      }
    }, (value) => discard?.call(value));
    if (start != _epoch || !open || !retained() || start != _epoch) {
      final value = accepted;
      if (value != null) discard?.call(value);
      return null;
    }
    return accepted;
  }

  Future<T?> submit<T extends Object>(
    String op,
    Map<String, Object> fields, {
    String? id,
    bool write = true,
  }) async {
    if (op.isEmpty || !open || (write && (id == null || id.isEmpty)))
      return null;
    final frozen = Map<String, Object>.unmodifiable(fields);
    return withSession<T>((s) => transport.request<T>(s, op, frozen, id));
  }

  // M2: contactConsent, putContact, syncContacts, bindTarget and alertSettings.
  // Validating the response shape is not proof of dispatch or device delivery.
  static int? m2WriteRevision(Object raw) {
    if (raw is! Map) return null;
    final fields = Map<Object?, Object?>.of(raw);
    const keys = {'event_id', 'revision', 'effective_from', 'row_id'};
    bool text(Object? value) => value is String && value.isNotEmpty;
    final revision = fields['revision'];
    if (revision is! int || revision < 0 || !text(fields['event_id']) ||
        !fields.keys.every(keys.contains) ||
        fields.containsKey('effective_from') && !text(fields['effective_from']) ||
        fields.containsKey('row_id') && !text(fields['row_id'])) return null;
    return revision;
  }
}

// Install this decorator before constructing AccessController. A3 invokes
// invalidateReads synchronously on every wipe, including offline and logout.
final class SessionGuard implements GuardPort {
  final GuardPort base;
  late final ChatSession chat;
  SessionGuard(this.base, ChatTransport transport) {
    chat = ChatSession(AccessController(this), transport);
  }
  @override
  void invalidateReads() {
    try {
      chat.invalidate();
    } finally {
      base.invalidateReads();
    }
  }

  @override
  bool mayRead(Stamp s) => base.mayRead(s);
  @override
  bool mayRing() => base.mayRing();
  @override
  bool mayType({required bool offline}) => base.mayType(offline: offline);
  @override
  bool currentControl(int revision, Gate next) =>
      base.currentControl(revision, next);
  @override
  bool get restartPending => base.restartPending;
  @override
  Future<Reply> verify(Uint8List digits, {required bool offline}) =>
      base.verify(digits, offline: offline);
  @override
  Future<Stamp?> takeRegistration(String flow) => base.takeRegistration(flow);
  @override
  Future<void> preserveRestart(String ref) => base.preserveRestart(ref);
  @override
  Future<Stamp?> reconcileRestart() => base.reconcileRestart();
  @override
  void cover() => base.cover();
  @override
  void discardContent() => base.discardContent();
  @override
  void stopCall() => base.stopCall();
  @override
  void reconnectCallFor(Duration limit) => base.reconnectCallFor(limit);
}

// A pending change is issued by the device, not inferred from missing permission.
// The source keeps the same key until it atomically records this exact revision.
typedef TargetChange = ({
  String platform, String environment, String? handle, int revision, String operation,
  bool Function() current, bool Function(int revision) record,
});
abstract interface class DeviceTargets implements ChatTransport {
  TargetChange? pendingTarget(Stamp stamp);
}

// Only a durable, observed event is eligible. Opening a room, preview or
// receiving a sync delta is never itself a delivery or read receipt.
typedef PendingReceipt = ({
  String room, String message, String key, int revision,
  bool read, bool preview, bool pairAllowed,
  bool Function() current, bool Function() record,
});
abstract interface class DeviceReceipts implements ChatTransport {
  PendingReceipt? pendingReceipt(Stamp stamp);
}
