import '../access/controller.dart' show Stamp;
import '../chat_installation.dart' show EntryStore;
import '../runtime.dart' show PrivacyValue, Scan, Sealed;
import '../shell/ports.dart' show Options;
import '../sync/cursor.dart' show Change;

/// The native repository independently authenticates the lease and scope at
/// commit, binds receipts to individual calls and returns immutable values.
abstract interface class StoreActionsSource {
  Future<Options> options(Stamp stamp);
  Future<bool> idle(Stamp stamp, int minutes, String op);
  Future<bool> contacts(Stamp stamp, bool enabled, String op);
  Future<PrivacyValue> privacy(Stamp stamp, String field);
  Future<List<({String id, String name})>> blocks(Stamp stamp);
  Future<bool> block(Stamp stamp, String id, bool enabled, String op);
  Future<bool> update(Stamp stamp, Change event, int epoch);
  Future<Sealed> encrypt(
    Stamp stamp,
    String room,
    String body,
    String? quote,
    String? excerpt,
  );
  Future<String> encryptDraft(Stamp stamp, String room, String body);
  Future<({String body, int revision})> draft(Stamp stamp, String room);
  Future<bool> locate(Stamp stamp, String room, String id);
  Future<bool> batch(
    Stamp stamp,
    String room,
    Map<String, int> revisions,
    String action,
    String? dest,
    bool author,
    bool both,
    String op,
  );
  Future<List<String>> details(Stamp stamp, String room, String id);
  Future<bool> attach(
    Stamp stamp,
    String room,
    String kind,
    Object? value,
    String op,
  );
  Future<bool> microphone(Stamp stamp);
  Future<Scan?> scan(Stamp stamp);

  /// Require signed authority for this scope and the exact operation. Only
  /// the native repository decides whether a receipt-free read is allowed.
  Future<T> request<T>(
    Stamp scope,
    String operation,
    Map<String, Object> fields,
    String? id,
  );
}

base mixin StoreActions on EntryStore {
  StoreActionsSource get actions;

  /// Capture authorization and the current epoch when acquiring the guard.
  bool Function()? storeGuard(Stamp? stamp);

  Never _denyAction() => throw StateError('Store action unavailable');

  void _requireId(String? id) {
    if (id != null && id.isEmpty) _denyAction();
  }

  Object? _freezeInput(Object? value) {
    if (value is List<String>) return List<String>.unmodifiable(value);
    if (value is List<int>) return List<int>.unmodifiable(value);
    if (value is List<Object?>) {
      return List<Object?>.unmodifiable(value.map(_freezeInput));
    }
    if (value is Map<String, int>) return Map<String, int>.unmodifiable(value);
    if (value is Map<String, String>) {
      return Map<String, String>.unmodifiable(value);
    }
    if (value is Map<String, Object>) {
      return Map<String, Object>.unmodifiable(
        value.map((key, item) => MapEntry(key, _freezeInput(item)!)),
      );
    }
    if (value is Map<String, Object?>) {
      return Map<String, Object?>.unmodifiable(
        value.map((key, item) => MapEntry(key, _freezeInput(item))),
      );
    }
    if (value is Map<Object?, Object?>) {
      return Map<Object?, Object?>.unmodifiable(
        value.map((key, item) => MapEntry(key, _freezeInput(item))),
      );
    }
    return value;
  }

  Future<T> _runAction<T>(
    Stamp stamp,
    Future<T> Function(StoreActionsSource Function() source) call, {
    T Function(T value)? freeze,
  }) async {
    try {
      final valid = storeGuard(stamp);
      if (valid == null || !valid()) _denyAction();
      final repository = actions;
      StoreActionsSource source() {
        if (!valid()) _denyAction();
        return repository;
      }

      final result = await call(source);
      if (!valid()) _denyAction();
      return freeze == null ? result : freeze(result);
    } catch (_) {
      _denyAction();
    }
  }

  @override
  Future<Options> options(Stamp stamp) =>
      _runAction(stamp, (source) => source().options(stamp));

  @override
  Future<bool> idle(Stamp stamp, int minutes, String op) =>
      _runAction(stamp, (source) {
        _requireId(op);
        return source().idle(stamp, minutes, op);
      });

  @override
  Future<bool> contacts(Stamp stamp, bool enabled, String op) =>
      _runAction(stamp, (source) {
        _requireId(op);
        return source().contacts(stamp, enabled, op);
      });

  @override
  Future<PrivacyValue> privacy(Stamp stamp, String field) =>
      _runAction<PrivacyValue>(
        stamp,
        (source) => source().privacy(stamp, field),
        freeze: (value) => (
          audience: value.audience,
          allow: Set<String>.unmodifiable(value.allow),
          deny: Set<String>.unmodifiable(value.deny),
        ),
      );

  @override
  Future<List<({String id, String name})>> blocks(Stamp stamp) =>
      _runAction<List<({String id, String name})>>(
        stamp,
        (source) => source().blocks(stamp),
        freeze: (value) => List<({String id, String name})>.unmodifiable(value),
      );

  @override
  Future<bool> block(Stamp stamp, String id, bool enabled, String op) =>
      _runAction(stamp, (source) {
        _requireId(id);
        _requireId(op);
        return source().block(stamp, id, enabled, op);
      });

  @override
  Future<bool> update(Stamp stamp, Change event, int epoch) =>
      _runAction(stamp, (source) => source().update(stamp, event, epoch));

  @override
  Future<Sealed> encrypt(
    Stamp stamp,
    String room,
    String body,
    String? quote,
    String? excerpt,
  ) => _runAction<Sealed>(
    stamp,
    (source) {
      _requireId(quote);
      return source().encrypt(stamp, room, body, quote, excerpt);
    },
    freeze: (value) {
      if (value.ref.trim().isEmpty || value.ref == body) _denyAction();
      return value;
    },
  );

  @override
  Future<String> encryptDraft(Stamp stamp, String room, String body) =>
      _runAction<String>(
        stamp,
        (source) => source().encryptDraft(stamp, room, body),
        freeze: (ref) {
          if (ref.trim().isEmpty || ref == body) _denyAction();
          return ref;
        },
      );

  @override
  Future<({String body, int revision})> draft(Stamp stamp, String room) =>
      _runAction(stamp, (source) => source().draft(stamp, room));

  @override
  Future<bool> locate(Stamp stamp, String room, String id) =>
      _runAction(stamp, (source) {
        _requireId(id);
        return source().locate(stamp, room, id);
      });

  @override
  Future<bool> batch(
    Stamp stamp,
    String room,
    Map<String, int> revisions,
    String action,
    String? dest,
    bool author,
    bool both,
    String op,
  ) => _runAction(stamp, (source) {
    _requireId(op);
    _requireId(dest);
    final frozen = Map<String, int>.unmodifiable(revisions);
    for (final entry in frozen.entries) {
      if (entry.key.isEmpty || entry.value <= 0) _denyAction();
    }
    return source().batch(stamp, room, frozen, action, dest, author, both, op);
  });

  @override
  Future<List<String>> details(Stamp stamp, String room, String id) =>
      _runAction<List<String>>(
        stamp,
        (source) {
          _requireId(id);
          return source().details(stamp, room, id);
        },
        freeze: (value) => List<String>.unmodifiable(value),
      );

  @override
  Future<bool> attach(
    Stamp stamp,
    String room,
    String kind,
    Object? value,
    String op,
  ) => _runAction(stamp, (source) {
    _requireId(op);
    final frozen = _freezeInput(value);
    return source().attach(stamp, room, kind, frozen, op);
  });

  @override
  Future<bool> microphone(Stamp stamp) =>
      _runAction(stamp, (source) => source().microphone(stamp));

  @override
  Future<Scan?> scan(Stamp stamp) =>
      _runAction(stamp, (source) => source().scan(stamp));

  @override
  Future<T> request<T>(
    Stamp scope,
    String operation,
    Map<String, Object> fields,
    String? id,
  ) => _runAction<T>(scope, (source) {
    _requireId(id);
    final frozen = Map<String, Object>.unmodifiable(
      fields.map((key, value) => MapEntry(key, _freezeInput(value)!)),
    );
    return source().request<T>(scope, operation, frozen, id);
  });
}
