import 'media.dart';

abstract interface class LeaseDevice {
  // Recheck current device proof, exact handle and protected media on every
  // observation and install. Return zero when proof is missing or revoked.
  Duration remaining(Lease lease);
  bool install(Lease lease);
  bool connectedFor(Lease lease);
  // Terminal, idempotent revocation scoped to this exact lease and handle.
  // Retired handles must never be reused.
  void release(Lease lease);
}

final class InstalledLease {
  final LeaseDevice _device;
  String? _call;
  int _seat = 0;
  int _epoch = 0;
  int _generation = 0;
  bool _installing = false;
  Lease? _current, _pending;

  InstalledLease(this._device);

  Lease? get current => _current;

  void bind(String call, int seat) {
    if (_call == call && _seat == seat) return;
    _reset(call, seat);
  }

  Duration remaining(Lease lease) {
    if (lease.call.isEmpty || lease.call != _call ||
        lease.seat <= 0 || lease.seat != _seat || lease.epoch <= 0 ||
        lease.handle.isEmpty ||
        !const {'direct', 'relay', 'sfu', 'sfu-relay'}.contains(lease.route) ||
        !lease.until.isAfter(DateTime.now())) {
      return Duration.zero;
    }
    final generation = _generation;
    final proof = _device.remaining(lease);
    final wall = lease.until.difference(DateTime.now());
    if (generation != _generation || proof <= Duration.zero ||
        wall <= Duration.zero) {
      return Duration.zero;
    }
    return proof < wall ? proof : wall;
  }

  bool install(Lease lease) {
    if (_installing || lease.epoch < _epoch) return false;
    final previous = _current;
    if (previous != null && !identical(previous, lease) &&
        previous.handle == lease.handle) {
      return false;
    }
    _installing = true;
    _pending = lease;
    var installed = false;
    try {
      if (remaining(lease) <= Duration.zero || !identical(_pending, lease)) {
        return false;
      }
      if (!identical(previous, lease) && !_device.install(lease)) {
        return false;
      }
      if (!identical(_pending, lease) || remaining(lease) <= Duration.zero ||
          !identical(_pending, lease)) {
        return false;
      }
      _current = lease;
      _epoch = lease.epoch;
      if (previous != null && !identical(previous, lease)) {
        _device.release(previous);
        if (!identical(_pending, lease) || remaining(lease) <= Duration.zero ||
            !identical(_pending, lease)) {
          return false;
        }
      }
      installed = true;
      return true;
    } finally {
      _pending = null;
      try {
        if (!installed) release(lease);
      } finally {
        _installing = false;
      }
    }
  }

  bool connectedFor(Lease lease) {
    return identical(_current, lease) && remaining(lease) > Duration.zero &&
        identical(_current, lease) && _device.connectedFor(lease) &&
        identical(_current, lease) && remaining(lease) > Duration.zero &&
        identical(_current, lease);
  }

  void release(Lease lease) {
    if (identical(_pending, lease)) _pending = null;
    if (identical(_current, lease)) _current = null;
    _device.release(lease);
  }

  void clear() => _reset(null, 0);

  void _reset(String? call, int seat) {
    final current = _current;
    final pending = _pending;
    _generation++;
    _call = call;
    _seat = seat;
    _epoch = 0;
    _current = null;
    _pending = null;
    if (current != null) _device.release(current);
    if (pending != null && !identical(pending, current)) {
      _device.release(pending);
    }
  }
}
