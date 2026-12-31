import 'dart:async';

import 'live_link.dart';
import 'media.dart' show Lease;
import 'path_retry.dart';

/// Path reachability is a hint. The separate link observer reports the
/// installed media fence becoming usable or terminal for the named lease.
typedef PathPrimitives = ({
  void Function() Function(Object, LegIdentity, void Function()) path,
  void Function() Function(Object, Lease, void Function()) link,
});

mixin LivePaths on LiveLink implements PathMonitor {
  PathPrimitives get paths;
  late final _retry = PathRetry(this);
  final _waiters = Map<Lease, Set<void Function()>>.identity();
  final _watches = Set<void Function()>.identity();

  void retryWithin(
    Duration limit, {
    required String call,
    required int seat,
    required Future<bool> Function() onPathReady,
  }) {
    final turn = legTurn;
    if (limit <= Duration.zero || !sameLeg(call, seat, turn)) return;
    _retry.start(
      limit,
      call: call,
      seat: seat,
      onPathReady: () async {
        if (!sameLeg(call, seat, turn)) return false;
        final ready = await onPathReady();
        return ready && sameLeg(call, seat, turn);
      },
    );
  }

  @override
  void Function() watch(
    String call,
    int seat,
    Duration limit,
    void Function() onReady,
  ) {
    final turn = legTurn;
    if (limit <= Duration.zero || !sameLeg(call, seat, turn)) denyCall();
    final cap = limit > const Duration(seconds: 30)
        ? const Duration(seconds: 30)
        : limit;
    final clock = Stopwatch()..start();
    var ended = false, notifying = false;
    void Function()? detach;
    Timer? timer;
    void stop() {
      if (ended) return;
      ended = true;
      _watches.remove(stop);
      timer?.cancel();
      detach?.call();
    }

    bool active() =>
        !ended && clock.elapsed < cap && sameLeg(call, seat, turn) && !ended;
    _watches.add(stop);
    timer = Timer(cap, stop);
    try {
      final remove = paths.path(ticket, (call: call, seat: seat), () {
        if (ended || notifying) return;
        notifying = true;
        try {
          if (active())
            onReady();
          else
            stop();
        } finally {
          notifying = false;
        }
      });
      if (ended) {
        remove();
      } else {
        detach = remove;
        if (!active()) stop();
      }
      return stop;
    } catch (_) {
      stop();
      denyCall();
    }
  }

  Future<void> waitForLink(Lease lease, Duration limit) {
    final left = remaining(lease);
    final cap = limit < left ? limit : left;
    if (cap <= Duration.zero || !authorizedLease(lease) || connectedFor(lease))
      return Future<void>.value();
    final done = Completer<void>();
    final waiters = _waiters.putIfAbsent(
      lease,
      () => Set<void Function()>.identity(),
    );
    Timer? timer;
    void Function()? detach;
    void complete() {
      if (done.isCompleted) return;
      done.complete();
      timer?.cancel();
      waiters.remove(complete);
      if (waiters.isEmpty && identical(_waiters[lease], waiters))
        _waiters.remove(lease);
      detach?.call();
    }

    waiters.add(complete);
    timer = Timer(cap, complete);
    try {
      final remove = paths.link(ticket, lease, complete);
      if (done.isCompleted) {
        remove();
      } else {
        detach = remove;
        if (!authorizedLease(lease) || connectedFor(lease)) complete();
      }
    } catch (_) {
      complete();
      denyCall();
    }
    return done.future;
  }

  void cancelPaths([Lease? lease]) {
    final callbacks = <void Function()>[
      if (lease == null) ...[_retry.cancel, ..._watches],
      for (final entry in _waiters.entries)
        if (lease == null || identical(lease, entry.key)) ...entry.value,
    ];
    var failed = false;
    for (final stop in callbacks) {
      try {
        stop();
      } catch (_) {
        failed = true;
      }
    }
    if (failed) denyCall();
  }
}
