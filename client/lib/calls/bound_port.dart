import 'leg_binding.dart';
import 'media.dart';
import 'verified_events.dart';

final class BoundCallPort implements CallPort, CallEventSource {
  final RTDevice _device;
  final LegBinding _binding;
  bool _eventsClaimed = false;

  BoundCallPort(RTDevice device)
      : _device = device,
        _binding = LegBinding(device);

  @override
  void Function() watchCallEvents(Future<bool> Function(CallEvent) accept) {
    if (_eventsClaimed) throw StateError('Call events already claimed');
    _eventsClaimed = true;
    var live = false;
    var busy = false;
    var last = 0;
    final dispose = _device.watchCallEvents((event) async {
      if (!live || busy || event.sequence <= last ||
          event.sequence > 9007199254740991) return false;
      busy = true;
      try {
        if (!event.current() || !live) return false;
        last = event.sequence;
        final accepted = await accept(event);
        return live && event.current() && live && accepted;
      } catch (_) {
        return false;
      } finally {
        busy = false;
      }
    });
    live = true;
    return () {
      if (!live) return;
      live = false;
      dispose();
    };
  }

  bool _active(int generation) =>
      _binding.active && _binding.generation == generation;

  bool _protected(int generation) =>
      _active(generation) && protectedMedia && _active(generation);

  bool _current(Lease lease, int generation) =>
      _active(generation) && identical(_binding.leases.current, lease);

  @override
  Future<T?> send<T extends Object>(
    String op,
    Map<String, Object> body,
    String operation,
  ) => _device.send<T>(op, body, operation);

  @override
  bool validRing(String id, int revision) => _device.validRing(id, revision);

  @override
  void silence(String id) => _device.silence(id);

  @override
  bool get protectedMedia => _device.protectedMedia && _binding.surface.healthy;

  @override
  void bind(String call, int seat) => _binding.bind(call, seat);

  @override
  void stop() => _binding.stop();

  @override
  void suspend() => _binding.suspend();

  @override
  void retryWithin(Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  }) => _binding.retryWithin(limit,
      call: call, seat: seat, onPathReady: onPathReady);

  @override
  Duration remaining(Lease lease) {
    final generation = _binding.generation;
    if (!_protected(generation)) return Duration.zero;
    final left = _binding.leases.remaining(lease);
    return _protected(generation) ? left : Duration.zero;
  }

  @override
  bool install(Lease lease) {
    final generation = _binding.generation;
    final leases = _binding.leases;
    final previous = leases.current;
    var installed = false;
    try {
      if (remaining(lease) <= Duration.zero || !_active(generation) ||
          !identical(leases.current, previous)) return false;
      if (previous != null && !identical(previous, lease)) {
        if (!_binding.tracks.picture(false) ||
            !_current(previous, generation) ||
            remaining(lease) <= Duration.zero ||
            !_current(previous, generation)) return false;
      }
      if (!leases.install(lease) || !_current(lease, generation) ||
          remaining(lease) <= Duration.zero ||
          !_current(lease, generation)) return false;
      installed = true;
      return true;
    } finally {
      if (!installed) release(lease);
    }
  }

  @override
  bool connectedFor(Lease lease) {
    final generation = _binding.generation;
    return _current(lease, generation) && _protected(generation) &&
        _current(lease, generation) && _binding.leases.connectedFor(lease) &&
        _current(lease, generation) && _protected(generation) &&
        _current(lease, generation);
  }

  @override
  void release(Lease lease) {
    try {
      if (identical(_binding.leases.current, lease)) {
        _binding.tracks.picture(false);
      }
    } finally {
      _binding.leases.release(lease);
    }
  }

  @override
  Future<void> waitForLink(Lease lease, Duration limit) async {
    final generation = _binding.generation;
    if (limit <= Duration.zero || !_current(lease, generation)) {
      throw StateError('Invalid link wait');
    }
    final left = remaining(lease);
    if (left <= Duration.zero || !_current(lease, generation)) {
      throw StateError('Lease unavailable');
    }
    const maximum = Duration(seconds: 30);
    var timeout = limit < left ? limit : left;
    if (timeout > maximum) timeout = maximum;
    await _device.waitForLink(lease, timeout).timeout(timeout);
    if (!_current(lease, generation) || !connectedFor(lease) ||
        !_current(lease, generation)) {
      throw StateError('Link unavailable');
    }
  }

  @override
  String nextOperation() => _device.nextOperation();

  @override
  void audio(bool on) {
    if (on && (!_binding.active || !_binding.surface.healthy)) {
      throw StateError('Audio unavailable');
    }
    _binding.tracks.audio(on);
  }

  @override
  void camera(bool on) {
    if (on && (!_binding.active || !_binding.surface.healthy)) {
      throw StateError('Camera unavailable');
    }
    _binding.tracks.camera(on);
  }

  @override
  void limitHeight(int height) => _device.limitHeight(height);

  @override
  bool localAccess(String source) => _device.localAccess(source);

  @override
  Set<String> available(String category) => _device.available(category);

  @override
  void select(String category, String id) => _device.select(category, id);

  @override
  bool pictureInPicture(bool enabled, {Lease? lease, void Function()? onClosed}) {
    final generation = _binding.generation;
    if (enabled && (!_active(generation) || !_binding.surface.healthy)) {
      return false;
    }
    final accepted = _binding.tracks.picture(enabled,
        lease: lease, onClosed: onClosed);
    return accepted && (!enabled || (lease != null &&
        _current(lease, generation) && _binding.surface.healthy));
  }
}
