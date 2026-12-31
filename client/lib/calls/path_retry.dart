import 'dart:async';

abstract interface class PathMonitor {
  void Function() watch(
    String call,
    int seat,
    Duration limit,
    void Function() onReady,
  );
}

final class PathRetry {
  PathRetry(this._device);

  final PathMonitor _device;
  void Function()? _stop;
  int _generation = 0;

  void cancel() {
    ++_generation;
    final stop = _stop;
    _stop = null;
    stop?.call();
  }

  void start(Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  }) {
    const maximum = Duration(seconds: 30);
    final budget = limit > maximum ? maximum : limit;
    final clock = Stopwatch()..start();
    final generation = ++_generation;
    final previous = _stop;
    _stop = null;
    previous?.call();
    if (generation != _generation || clock.elapsed >= budget) return;

    Timer? watchdog;
    void Function()? unregister;
    var stopped = false;
    var busy = false;

    void stop() {
      if (stopped) return;
      stopped = true;
      if (generation == _generation) _stop = null;
      watchdog?.cancel();
      final release = unregister;
      unregister = null;
      release?.call();
    }

    bool valid() {
      if (stopped || generation != _generation) return false;
      if (clock.elapsed < budget) return true;
      stop();
      return false;
    }

    // A device signal permits recovery only. It is never proof of connectivity.
    Future<void> ready() async {
      if (!valid() || busy) return;
      busy = true;
      try {
        final recovered = await onPathReady();
        if (!valid()) return;
        if (recovered) stop();
      } catch (_) {
        stop();
      } finally {
        busy = false;
      }
    }

    _stop = stop;
    try {
      watchdog = Timer(budget - clock.elapsed, stop);
      final remaining = budget - clock.elapsed;
      if (remaining <= Duration.zero) {
        stop();
        return;
      }
      final release = _device.watch(call, seat, remaining, ready);
      // Registration may synchronously invalidate this attempt before returning.
      if (stopped || generation != _generation) {
        release();
      } else {
        unregister = release;
        if (clock.elapsed >= budget) stop();
      }
    } catch (_) {
      stop();
      rethrow;
    }
  }
}
