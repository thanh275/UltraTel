import 'installed_lease.dart';
import 'media.dart';
import 'surface.dart';

final class TrackGuard {
  final CallPort _device;
  final InstalledLease _installed;
  final CallSurface _surface;
  int _generation = 0;
  bool _busy = false;
  bool _stopping = false;
  final Set<bool> _disabling = {};

  TrackGuard(this._device, this._installed, this._surface);

  bool picture(bool enabled, {Lease? lease, void Function()? onClosed}) {
    if (!enabled) {
      final wasBusy = _busy;
      _busy = true;
      try {
        return _surface.close();
      } finally {
        _busy = wasBusy;
      }
    }
    if (_busy || lease == null) return false;
    _busy = true;
    try {
      return _surface.open(
        lease,
        () => identical(_installed.current, lease) &&
            _device.protectedMedia && _installed.connectedFor(lease) &&
            identical(_installed.current, lease),
        onClosed ?? () {},
      );
    } finally {
      _busy = false;
    }
  }

  void audio(bool on) => _track(false, on);
  void camera(bool on) => _track(true, on);

  void _off(bool camera) {
    _generation++;
    if (!_disabling.add(camera)) return;
    final wasBusy = _busy;
    _busy = true;
    try {
      if (camera) {
        _device.camera(false);
      } else {
        _device.audio(false);
      }
    } finally {
      _disabling.remove(camera);
      _busy = wasBusy;
    }
  }

  void _track(bool camera, bool on) {
    if (!on) {
      _off(camera);
      return;
    }
    if (_busy) throw StateError('Reentrant track enable');
    _busy = true;
    final generation = _generation;
    final lease = _installed.current;
    bool allowed() => lease != null && generation == _generation &&
        identical(_installed.current, lease) &&
        (camera ? lease.camera : lease.mic) &&
        _device.protectedMedia &&
        _device.localAccess(camera ? 'camera' : 'input') &&
        _installed.remaining(lease) > Duration.zero &&
        identical(_installed.current, lease) && generation == _generation;
    try {
      if (!allowed()) throw StateError('Track access denied');
      if (camera) {
        _device.camera(true);
      } else {
        _device.audio(true);
      }
      if (!allowed()) throw StateError('Track access lost');
    } catch (_) {
      try {
        _off(camera);
      } catch (_) {
        throw StateError('Track shutdown failed');
      }
      throw StateError('Track enable failed');
    } finally {
      _busy = false;
    }
  }

  void stop() {
    _generation++;
    if (_stopping) return;
    final wasBusy = _busy;
    _stopping = true;
    _busy = true;
    try {
      try {
        if (!_surface.close()) throw StateError('Surface shutdown failed');
      } finally {
        try {
          _off(false);
        } finally {
          _off(true);
        }
      }
    } finally {
      _busy = wasBusy;
      _stopping = false;
    }
  }
}
