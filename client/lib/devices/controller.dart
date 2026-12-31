import '../access/controller.dart';

enum Action { lock, release, revoke, rename, revokeOthers }

final class Device {
  final String id, label, os, version, ip, region;
  final DateTime? login;
  final DateTime lastSeen;
  final int revision, failures;
  final bool current, locked, revoked, pending;
  final String platform;
  const Device(
    this.id,
    this.label,
    this.os,
    this.version,
    this.ip,
    this.region,
    this.login,
    this.lastSeen,
    this.revision,
    this.failures,
    this.current,
    this.locked,
    this.revoked,
    this.pending,
    this.platform,
  );

  bool _sameDevice(Device other) =>
      id == other.id &&
      current == other.current &&
      platform == other.platform &&
      os == other.os &&
      version == other.version &&
      ip == other.ip &&
      region == other.region &&
      login == other.login &&
      lastSeen == other.lastSeen &&
      failures == other.failures &&
      pending == other.pending;
  bool _sameRow(Device other) =>
      _sameDevice(other) &&
      revision == other.revision &&
      locked == other.locked &&
      revoked == other.revoked &&
      label == other.label;
  // After an authenticated revision+1 release, Registry.List hides
  // both a retired lock and a signed-out session locked before revoke.
  // A historical failure count is not a fresh revoked login. Only the
  // server's PendingRetry flag distinguishes the latter, which persists.
  bool get _hiddenAfterRelease =>
      !current && revoked && locked && !pending && login != null;
  // A revoked session stays dead. Only the separate pending attempt
  // can be blocked, and only by a different, current installation.
  bool get mayLock =>
      !current &&
      !locked &&
      (!pending || failures > 0) &&
      (!revoked || pending);
  bool get mayRelease =>
      !current &&
      locked &&
      (pending ? failures > 0 : !revoked || _hiddenAfterRelease);
}

abstract interface class DevicesPort {
  Future<List<Device>> list(Stamp scope);
  // Success requires the signed transport's exact revision receipt.
  // Never accept a missing, uncertain or rejected reply as completion.
  Future<void> apply(
    Stamp scope,
    String id,
    int expected,
    Action action,
    String? label,
  );
}

final class DeviceController {
  final AccessController access;
  final DevicesPort _api;
  DeviceController(this.access, this._api);
  int _request = 0;
  void cancel() {
    ++_request;
  }

  Future<void> show(
    void Function(List<Device>) render, {
    bool lockedOnly = false,
  }) async {
    final request = ++_request;
    await access.read(_api.list, (rows) {
      if (request == _request)
        render(List.unmodifiable(rows.where((d) => !lockedOnly || d.locked)));
    }, (_) {});
  }

  // Validate both complete server projections. A missing lock cannot be
  // inferred from an empty, duplicate or unrelated actor's response.
  Map<String, Device>? _index(Stamp actor, List<Device> rows) {
    final map = <String, Device>{};
    for (final d in rows) {
      if (d.id.isEmpty ||
          d.revision <= 0 ||
          d.failures < 0 ||
          d.current != (d.id == actor.device) ||
          map.containsKey(d.id) ||
          d.current && (d.locked || d.revoked || d.pending) ||
          d.pending && (d.failures == 0 || d.current) ||
          d.revoked && !d.locked && !d.pending)
        return null;
      map[d.id] = d;
    }
    return map.containsKey(actor.device) ? Map.unmodifiable(map) : null;
  }

  bool _revoked(Device old, Device? next) {
    // Registry.List suppresses only a nonpending revoked row without
    // a remote lock. A locked session must still be listed for release.
    if (!old.locked) return next == null;
    return next != null &&
        next.locked &&
        next.revoked &&
        next.revision == old.revision + 1 &&
        old._sameDevice(next) &&
        old.label == next.label;
  }

  bool _confirmed(
    Map<String, Device> before,
    Map<String, Device> after,
    Device d,
    Action action,
    String? label,
  ) {
    if (!before.keys.toSet().containsAll(after.keys)) return false;
    for (final old in before.values) {
      final value = after[old.id];
      if (action == Action.revokeOthers) {
        final unchanged = old.current || old.pending || old.revoked;
        if (unchanged
            ? value == null || !old._sameRow(value)
            : !_revoked(old, value))
          return false;
        continue;
      }
      if (old.id != d.id) {
        if (value == null || !old._sameRow(value)) return false;
        continue;
      }
      if (action == Action.revoke) {
        if (!_revoked(old, value)) return false;
        continue;
      }
      if (action == Action.release && old.revoked && !old.pending) {
        if (!old._hiddenAfterRelease || value != null) return false;
        continue;
      }
      if (value == null ||
          !old._sameDevice(value) ||
          value.revision != old.revision + 1 ||
          value.revoked != old.revoked ||
          value.label != (action == Action.rename ? label : old.label) ||
          value.locked !=
              (action == Action.lock || action == Action.rename && old.locked))
        return false;
    }
    return true;
  }

  // Alerts never carry live actions. Resolve a fresh, revision-matched row first.
  Future<bool> act(
    String id,
    int expected,
    Action action, {
    String? name,
    Device? target,
  }) async {
    if (id.isEmpty ||
        expected <= 0 ||
        action == Action.rename && (name == null || name.trim().isEmpty))
      return false;
    final token = ++_request;
    Map<String, Device>? snapshot;
    Stamp? actor;
    await access.read(
      (s) {
        actor = s;
        return _api.list(s);
      },
      (rows) {
        if (token == _request && actor != null) snapshot = _index(actor!, rows);
      },
      (_) {},
    );
    final before = snapshot, who = actor;
    final d = before?[id];
    if (token != _request ||
        before == null ||
        who == null ||
        d == null ||
        d.revision != expected)
      return false;
    if ((d.pending || d.revoked) &&
        action != Action.release &&
        action != Action.lock) {
      return false;
    }
    if (action == Action.revokeOthers && !d.current ||
        d.current && action != Action.revokeOthers && action != Action.rename)
      return false;
    if (action == Action.lock && !d.mayLock ||
        action == Action.release && !d.mayRelease)
      return false;
    if (target != null && !target._sameRow(d)) return false;
    var applied = false;
    await access.read<bool>(
      (s) async {
        if (token != _request || !identical(s, actor)) return false;
        await _api.apply(
          s,
          id,
          expected,
          action,
          action == Action.rename ? name!.trim() : null,
        );
        return token == _request;
      },
      (ok) {
        applied = ok;
      },
      (_) {},
    );
    if (!applied || token != _request) return false;
    var checked = false;
    await access.read<List<Device>>(
      (s) {
        if (token != _request || !identical(s, actor))
          throw const FormatException();
        return _api.list(s);
      },
      (rows) {
        if (token != _request) return;
        final after = _index(who, rows);
        checked =
            after != null && _confirmed(before, after, d, action, name?.trim());
      },
      (_) {},
    );
    return checked && token == _request;
  }
}
