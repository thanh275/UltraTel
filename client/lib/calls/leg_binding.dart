import 'installed_lease.dart';
import 'track_guard.dart';
import 'surface.dart';
import 'path_retry.dart';
import 'media.dart';
import 'verified_events.dart';

abstract interface class RTDevice
    implements CallPort, LeaseDevice, NativeSurface, PathMonitor, CallEventSource {}

final class LegBinding {
  final RTDevice _device;
  final InstalledLease leases;
  final CallSurface surface;
  final PathRetry retry;
  late final TrackGuard tracks;
  String? _call;
  int _seat = 0;
  int _generation = 0;
  bool _cleaning = false;

  LegBinding(RTDevice device)
      : _device = device,
        leases = InstalledLease(device),
        surface = CallSurface(device),
        retry = PathRetry(device) {
    tracks = TrackGuard(device, leases, surface);
  }

  bool get active => _call != null;
  int get generation => _generation;

  void bind(String call, int seat) {
    if (_cleaning || (_call == call && _seat == seat)) return;
    if (call.isEmpty || seat <= 0) {
      stop();
      return;
    }
    _transition(call, seat);
  }

  void suspend() {
    if (_cleaning || !active) return;
    _transition(_call, _seat, retain: true);
  }

  void stop() {
    if (_cleaning) {
      _generation++;
      return;
    }
    _transition(null, 0);
  }

  void _transition(String? call, int seat, {bool retain = false}) {
    final generation = ++_generation;
    _cleaning = true;
    _call = null;
    _seat = 0;
    var needsStop = false;
    try {
      try {
        retry.cancel();
      } finally {
        try {
          tracks.stop();
        } finally {
          try {
            leases.clear();
          } finally {
            if (retain && generation == _generation) {
              needsStop = true;
              _device.suspend();
            } else {
              _device.stop();
            }
          }
        }
      }
      if (call == null || generation != _generation) return;
      if (!retain) {
        needsStop = true;
        _device.bind(call, seat);
        if (generation != _generation) return;
      }
      leases.bind(call, seat);
      if (generation != _generation) return;
      _seat = seat;
      _call = call;
      needsStop = false;
    } finally {
      try {
        if (needsStop) {
          try {
            leases.clear();
          } finally {
            _device.stop();
          }
        }
      } finally {
        _cleaning = false;
      }
    }
  }

  void retryWithin(Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  }) {
    final generation = _generation;
    bool current() => !_cleaning && active && generation == _generation &&
        _call == call && _seat == seat;
    if (!current()) return;
    retry.start(limit, call: call, seat: seat, onPathReady: () async {
      if (!current()) return false;
      final recovered = await onPathReady();
      return current() && recovered;
    });
  }
}
