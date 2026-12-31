import 'media.dart';

/// The OS adapter must target the exact lease and opaque token by identity.
/// Report loss even during entry. Results are synchronous observations, never
/// queued requests. Exit and camera halt must confirm the target is off,
/// including when already off, without affecting a replacement or its camera.
abstract interface class NativeSurface {
  bool enter(Lease lease, Object token, void Function() onLost);
  bool isOpen(Lease lease, Object token);
  bool exit(Lease lease, Object token);
  bool haltCamera(Lease lease, Object token);
}

final class _Registration {
  final Object token = Object();
  final Lease lease;
  final bool Function() current;
  final void Function() onClosed;
  bool deliberate = false;

  _Registration(this.lease, this.current, this.onClosed);
}

final class CallSurface {
  final NativeSurface _device;
  _Registration? _owner;
  bool _healthy = true;
  bool _busy = false;

  CallSurface(this._device);

  bool get healthy => _healthy;

  bool _observe(bool Function() action) {
    try {
      return action();
    } catch (_) {
      return false;
    }
  }

  bool _live(_Registration r) =>
      _healthy && identical(_owner, r) && DateTime.now().isBefore(r.lease.until);

  bool _current(_Registration r) =>
      _live(r) && _observe(r.current) && _live(r);

  bool _stop(_Registration r, {required bool camera}) {
    final exited = _observe(() => _device.exit(r.lease, r.token));
    final halted = !camera || _observe(() => _device.haltCamera(r.lease, r.token));
    if (!exited || !halted) _healthy = false;
    return _healthy;
  }

  void _lost(_Registration r) {
    if (!identical(_owner, r)) return;
    _owner = null;
    final wasBusy = _busy;
    _busy = true;
    try {
      _stop(r, camera: true);
      try {
        r.onClosed();
      } catch (_) {
        // A listener cannot undo retirement or interrupt native cleanup.
      }
    } finally {
      _busy = wasBusy;
    }
  }

  bool _accepted(_Registration r) {
    if (_current(r) &&
        _observe(() => _device.isOpen(r.lease, r.token)) &&
        _current(r)) return true;
    _lost(r);
    return false;
  }

  bool open(Lease lease, bool Function() current, void Function() onClosed) {
    if (_busy || !_healthy || _owner != null) return false;
    final r = _Registration(lease, current, onClosed);
    _busy = true;
    _owner = r;
    try {
      if (!_current(r)) {
        if (identical(_owner, r)) _owner = null;
        return false;
      }
      final entered = _observe(() => _device.enter(lease, r.token, () => _lost(r)));
      if (!identical(_owner, r)) {
        // Entry may have installed the target after a synchronous loss or close.
        _stop(r, camera: !r.deliberate || !entered);
        return false;
      }
      if (!entered) {
        _owner = null;
        _stop(r, camera: true);
        return false;
      }
      return _accepted(r);
    } finally {
      _busy = false;
    }
  }

  bool owns(Lease lease) {
    final r = _owner;
    if (_busy || r == null || !identical(r.lease, lease)) return false;
    _busy = true;
    try {
      return _accepted(r);
    } finally {
      _busy = false;
    }
  }

  /// Deliberate foreground return exits PiP only. The caller controls camera.
  bool close() {
    final r = _owner;
    if (r == null) return _healthy;
    r.deliberate = true;
    _owner = null;
    final wasBusy = _busy;
    _busy = true;
    try {
      return _stop(r, camera: false);
    } finally {
      _busy = wasBusy;
    }
  }
}
