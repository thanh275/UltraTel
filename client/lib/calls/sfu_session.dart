import 'dart:async';

import 'package:livekit_client/livekit_client.dart' as lk;

import 'media.dart' show Lease;
import 'sfu_config.dart';
import 'sfu_room.dart';

/// Trusted native hardware extension. Initialize LiveKit before provisioning
/// per-participant keys. Authenticate every value and the exact installed seat.
/// Independently cut media synchronously on loss, expiry and before every
/// handoff, even when Dart stalls.
abstract interface class SfuAuthority {
  // Return the same instance only for a proven safe room transfer, including
  // continued validity of the current TURN credentials.
  SfuConfig? configuration(Lease lease);
  String? takeTicket(Lease lease);

  // Registration may revoke inline. Disposal and cut are synchronous,
  // idempotent and terminal only for the exact lease and handle.
  void Function() watchSfu(Lease lease, void Function() lost);

  // Recheck authorized encrypted tracks, permissions and proof, then
  // atomically retarget to this exact lease or reject.
  bool attachSfu(Lease lease, lk.Room room);
  void cutSfu(Lease lease);
}

final class _Slot {
  final Lease lease;
  final SfuRoom room;
  final Duration limit;
  final Stopwatch age = Stopwatch()..start();
  Timer? timer;
  void Function()? unwatch;
  bool attached = false;

  _Slot(this.lease, this.room, this.limit);

  bool get unexpired => age.elapsed < limit &&
      lease.until.isAfter(DateTime.now());
}

final class SfuSession {
  final SfuAuthority _authority;
  final Duration Function(Lease) _remaining;
  _Slot? _current;
  Lease? _pending;
  int _generation = 0;
  bool _installing = false;

  SfuSession(this._authority, this._remaining);

  Duration _lifetime(Lease lease) {
    final proof = _remaining(lease);
    final wall = lease.until.difference(DateTime.now());
    if (proof <= Duration.zero || proof > const Duration(seconds: 20) ||
        wall <= Duration.zero) {
      return Duration.zero;
    }
    return proof < wall ? proof : wall;
  }

  bool _fresh(_Slot slot) => identical(_current, slot) &&
      slot.unexpired && _lifetime(slot.lease) > Duration.zero &&
      identical(_current, slot) && slot.unexpired;

  static void _quiet(void Function() action) {
    try {
      action();
    } catch (_) {}
  }

  void _retire(_Slot slot, {bool transfer = false}) {
    _quiet(() => _authority.cutSfu(slot.lease));
    _quiet(() => slot.timer?.cancel());
    _quiet(() => slot.unwatch?.call());
    if (!transfer) _quiet(slot.room.close);
  }

  void _drop(_Slot slot) {
    if (!identical(_current, slot)) return;
    _current = null;
    _generation++;
    _retire(slot);
  }

  SfuRoom _create(SfuConfig config) {
    late final SfuRoom room;
    room = SfuRoom(config, () {
      final owner = _current;
      if (owner != null && identical(owner.room, room)) _drop(owner);
    });
    return room;
  }

  bool _canTransfer(_Slot old, Lease lease, SfuConfig config) {
    final prior = old.lease;
    return old.attached && identical(old.room.config, config) &&
        prior.call == lease.call && prior.seat == lease.seat &&
        prior.route == lease.route && prior.epoch == lease.epoch &&
        prior.mic == lease.mic && prior.camera == lease.camera &&
        prior.handle != lease.handle && old.unexpired &&
        old.room.connected && old.unexpired;
  }

  bool install(Lease lease) {
    if (_installing) return false;
    _installing = true;
    _pending = lease;
    final generation = ++_generation;
    bool active() => generation == _generation && identical(_pending, lease);
    var installed = false;
    var registered = false;
    try {
      if (_lifetime(lease) <= Duration.zero || !active()) return false;
      final config = _authority.configuration(lease);
      if (!active() || config == null || !config.accepts(lease) || !active()) {
        return false;
      }
      final old = _current;
      final transfer = old != null && _canTransfer(old, lease, config);
      if (!active()) return false;
      if (old != null && !transfer) {
        _current = null;
        _retire(old);
        if (!active()) return false;
      }
      final limit = _lifetime(lease);
      if (!active() || limit <= Duration.zero) return false;
      if (transfer && !old.unexpired) return false;
      final room = transfer ? old.room : _create(config);
      final slot = _Slot(lease, room, limit);
      _current = slot;
      registered = true;
      if (transfer) _retire(old, transfer: true);
      if (!active() || !_fresh(slot)) return false;
      final delay = limit - slot.age.elapsed;
      if (delay <= Duration.zero) return false;
      slot.timer = Timer(delay, () => _drop(slot));
      final dispose = _authority.watchSfu(lease, () => _drop(slot));
      if (!active() || !identical(_current, slot)) {
        _quiet(dispose);
        return false;
      }
      slot.unwatch = dispose;
      if (!_fresh(slot)) return false;
      if (transfer) {
        installed = _attach(slot);
      } else {
        final remaining = _lifetime(lease);
        final budget = limit - slot.age.elapsed;
        if (!active() || remaining <= Duration.zero || budget <= Duration.zero) {
          return false;
        }
        unawaited(_join(slot, remaining < budget ? remaining : budget));
        installed = active() && _fresh(slot);
      }
      return installed;
    } catch (_) {
      return false;
    } finally {
      _pending = null;
      if (!installed) {
        final slot = _current;
        if (slot != null) _drop(slot);
        if (!registered) _quiet(() => _authority.cutSfu(lease));
      }
      _installing = false;
    }
  }

  Future<void> _join(_Slot slot, Duration limit) async {
    try {
      final joined = await slot.room.join(
        slot.lease,
        limit,
        () => _fresh(slot),
        () => _fresh(slot) ? _authority.takeTicket(slot.lease) : null,
      );
      if (!joined || !_attach(slot)) _drop(slot);
    } catch (_) {
      _drop(slot);
    }
  }

  bool _attach(_Slot slot) {
    if (!_fresh(slot)) return false;
    final room = slot.room.verified;
    if (room == null || !_fresh(slot) ||
        !_authority.attachSfu(slot.lease, room) || !_fresh(slot) ||
        !slot.room.connected || !_fresh(slot)) {
      return false;
    }
    slot.attached = true;
    return true;
  }

  bool connectedFor(Lease lease) {
    final slot = _current;
    if (slot == null || !identical(slot.lease, lease)) return false;
    try {
      if (_fresh(slot)) {
        if (!slot.attached) return false;
        if (slot.room.connected && _fresh(slot)) return true;
      }
    } catch (_) {}
    _drop(slot);
    return false;
  }

  void release(Lease lease) {
    if (identical(_pending, lease)) {
      _pending = null;
      _generation++;
    }
    final slot = _current;
    if (slot != null && identical(slot.lease, lease)) _drop(slot);
  }

  void clear() {
    _pending = null;
    _generation++;
    final slot = _current;
    if (slot != null) _drop(slot);
  }
}
