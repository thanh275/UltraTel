import 'dart:async' show Completer;
import 'dart:typed_data';

import 'package:flutter/widgets.dart' show Widget;

import 'access/controller.dart';
import 'devices/controller.dart';
import 'identity/controller.dart' as a;
import 'installed.dart';
import 'restart/controller.dart';
import 'runtime.dart';
part 'guarded_vault.dart';

Never _deny() => throw StateError('binding unavailable');
final _used = Expando<bool>();

// Only the protected factory can reconcile an ambiguous action against the
// authoritative durable state. It must do so BEFORE handing out new ports.
// This process-local fence never stores a PIN, restart proof or content key.
final class _BindingFence {
  bool occupied = false;
  String? installation;
  final attempted = <String>{};

  void admit(GuardedDevice device, GuardedVault vault) {
    vault._check(0);
    final pending = vault._v.blocked;
    if (installation != null && installation != vault._id) _deny();
    if (!device.online ||
        device._d.restartPending != pending ||
        vault._v.blocked != pending)
      _deny();
    vault._check(0);
    installation ??= vault._id;
  }
}

// A second, process-local guard around an independently trusted adapter.
Installation guardMobile(Installation host) {
  if (!const {'IP', 'AN'}.contains(host.platform)) _deny();
  final fence = _BindingFence();
  return Installation(
    platform: host.platform,
    environment: host.environment,
    origin: host.origin,
    verified: host.verified,
    deliver: host.deliver,
    bind: (r, emit, ended) {
      if (r.grant.platform != host.platform ||
          r.environment != host.environment ||
          r.origin != host.origin)
        _deny();
      if (fence.occupied) _deny();
      fence.occupied = true;
      GuardedDevice? owner;
      var done = false, early = false, detached = false, closing = false;
      // Losing the local lease must always detach Boot. This does not
      // acknowledge remote cancellation. Only the actual host callback
      // can free the factory slot, even if close throws or returns early.
      void detach() {
        if (detached) return;
        detached = true;
        owner?._end();
        ended();
      }

      void hostEnded() {
        if (done) return;
        done = true;
        fence.occupied = false;
        detach();
      }

      void control(ControlEvent e) {
        if (detached || closing) return;
        if (owner == null) early = true;
        if (e != ControlEvent.refresh && e != ControlEvent.online) {
          owner?._cut(true);
        }
        if (!detached && !closing) emit(e);
      }

      // The host owns failed acquisitions per Installation.bind.
      final Components p;
      try {
        p = host.bind(r, control, hostEnded);
      } catch (_) {
        // Never allow a callback from a failed acquisition to release a
        // later slot. A throwing factory is responsible for its own cleanup.
        done = detached = true;
        fence.occupied = false;
        _deny();
      }
      void shutdown() {
        if (closing || done) return;
        closing = true;
        try {
          try {
            p.data.cancelAll();
          } finally {
            try {
              if (!done) p.device.invalidateInput();
            } finally {
              if (!done) p.device.close();
            }
          }
        } finally {
          detach();
        }
        if (!done) _deny();
      }

      try {
        if (done ||
            early ||
            p.device is GuardedDevice ||
            p.vault is GuardedVault ||
            p.restart is _GuardedRestart ||
            _used[p.device] == true ||
            _used[p.vault] == true ||
            _used[p.data] == true)
          _deny();
        _used[p.device] = _used[p.vault] = _used[p.data] = true;
        final d = GuardedDevice._(p.device, shutdown);
        owner = d;
        final v = GuardedVault._(
          d,
          p.vault,
          p.vault.installation,
          fence.attempted,
        );
        fence.admit(d, v);
        return (
          device: d,
          vault: v,
          data: p.data,
          restart: _GuardedRestart(v, p.restart),
          audio: p.audio,
          book: p.book,
          media: p.media,
          viewer: p.viewer,
          calls: p.calls,
        );
      } catch (_) {
        owner?._end();
        shutdown();
        _deny();
      }
    },
  );
}

final class GuardedDevice implements DeviceBinding {
  final DeviceBinding _d;
  final void Function() _shutdown;
  GuardedDevice._(this._d, this._shutdown);
  int _rev = 0;
  bool _dead = false,
      _verifying = false,
      _vaultBusy = false,
      _restartActive = false;
  Object? _busy;
  a.Step? _step;
  Stamp? _session;
  // The restart stays fenced from dispatch through the guarded handoff.
  // A local interruption only ends this binding, never the server operation.
  Stamp? _postAck;
  String? _arm;
  final _waiters = <void Function()>{};

  // Release local awaiters even if a stale provider future never completes.
  // No cancellation receipt is inferred. Late results cannot enter a new life.
  Future<T> _watch<T>(Future<T> Function() start) async {
    if (_dead) _deny();
    final lost = Completer<T>();
    void abort() => lost.completeError(StateError('binding ended'));
    _waiters.add(abort);
    try {
      return await Future.any<T>([lost.future, Future<T>.sync(start)]);
    } finally {
      _waiters.remove(abort);
    }
  }

  void _cut(bool input) {
    if (_dead) return;
    if (_verifying ||
        _busy != null ||
        _vaultBusy ||
        _restartActive ||
        (input && _arm != null)) {
      _retire();
      return;
    }
    ++_rev;
    _session = null;
    // Foreground covers before a completed registration is taken. Two
    // covers also precede sealing a restart; neither grants new input.
    if (input || _step?.next != a.Stage.registered) _step = null;
    if (input) _arm = null;
  }

  void _end() {
    if (_dead) return;
    _dead = true;
    _postAck = null;
    ++_rev;
    _step = null;
    _session = null;
    _arm = null;
    for (final abort in _waiters) {
      abort();
    }
    _waiters.clear();
  }

  @override
  void close() {
    if (_dead) return;
    _end();
    _shutdown();
  }

  void _retire() {
    try {
      close();
    } catch (_) {
      // shutdown already detached locally; no reuse without hostEnded.
    }
  }

  @override
  void invalidateInput() {
    _cut(true);
    if (!_dead) _d.invalidateInput();
  }

  @override
  void cover() {
    _cut(false);
    if (!_dead) _d.cover();
  }

  @override
  void invalidateReads() {
    _cut(false);
    if (!_dead) _d.invalidateReads();
  }

  @override
  void discardContent() {
    if (!_dead) _d.discardContent();
  }

  @override
  void stopCall() {
    if (!_dead) _d.stopCall();
  }

  @override
  void reconnectCallFor(Duration limit) {
    if (_live(_rev)) _d.reconnectCallFor(limit);
  }

  bool _live(int t) => !_dead && t == _rev;
  bool _ok(bool Function() f) {
    final t = _rev;
    try {
      return _live(t) && f() && _live(t);
    } catch (_) {
      return false;
    }
  }

  @override
  bool get online => _ok(() => _d.online);
  @override
  bool get hasDevice {
    final t = _rev;
    if (!_live(t)) _deny();
    final v = _d.hasDevice;
    return _live(t) ? v : _deny();
  }

  @override
  bool get currentLease => _ok(() => _d.online && _d.currentLease);
  @override
  bool get restartPending => !_ok(() => _arm == null && !_d.restartPending);
  @override
  bool mayType({required bool offline}) => _ok(
    () =>
        _d.online != offline && !restartPending && _d.mayType(offline: offline),
  );
  @override
  bool mayRing() => _ok(() => online && !restartPending && _d.mayRing());
  @override
  bool currentControl(int r, Gate g) =>
      _ok(() => r > 0 && _d.currentControl(r, g));
  bool _valid(Stamp s) => _ok(() => s.valid && currentLease && _d.mayRead(s));
  @override
  bool mayRead(Stamp s) {
    if (!identical(_session, s)) return false;
    final allowed = _valid(s);
    if (_restartActive && !allowed) {
      _retire();
      return false;
    }
    // Only the matching post-ACK read may end the handoff. The checks
    // before ACK and those inside the vault cannot consume it.
    if (!_vaultBusy && allowed && identical(_postAck, s)) {
      _postAck = null;
      _restartActive = false;
    }
    return allowed;
  }

  @override
  String? get boundNumber {
    final t = _rev;
    final n = online ? _d.boundNumber : null;
    return _live(t) ? n : null;
  }

  @override
  Widget? loginQr() => null;
  // Only RestartController may initiate these via the paired vault.
  @override
  Future<void> preserveRestart(String ref) async => _deny();
  @override
  Future<Stamp?> reconcileRestart() async => _deny();

  Future<T> _run<T>(
    Future<T> Function() f, {
    Stamp? actor,
    bool net = true,
    void Function(T)? accept,
  }) async {
    final t = _rev;
    void check() {
      if (!_live(t) ||
          (net && !online) ||
          (actor != null && !mayRead(actor)) ||
          !_live(t))
        _deny();
    }

    if (_busy != null || !_live(t)) _deny();
    final token = Object();
    _busy = token;
    try {
      check();
      final x = await _watch(f);
      check();
      accept?.call(x);
      check();
      return x;
    } catch (_) {
      _deny();
    } finally {
      if (identical(token, _busy)) _busy = null;
    }
  }

  @override
  Future<ControlBlock?> renew() => _run(_d.renew);
  @override
  Future<a.Bootstrap> policy() {
    invalidateInput();
    return _run(_d.policy);
  }

  @override
  Future<String> bind(a.Stage k, List<String> f) => _run(
    () => k == (_step?.next ?? a.Stage.number) && f.length <= 2
        ? _d.bind(k, List.unmodifiable(f))
        : _deny(),
  );
  @override
  Future<a.Step> begin(a.Purpose p, String ref) => _run(
    () {
      if (_step != null ||
          ref.isEmpty ||
          !const {
            a.Purpose.login,
            a.Purpose.signup,
            a.Purpose.newOwner,
          }.contains(p))
        _deny();
      return _d.begin(p, ref);
    },
    accept: (s) {
      if (s.flow.isEmpty ||
          s.purpose != p ||
          s.next != (p == a.Purpose.login ? a.Stage.email : a.Stage.sms))
        _deny();
      _step = s;
    },
  );
  @override
  Future<a.Step> advance(a.Step s, String ref) => _run(
    () {
      if (!identical(s, _step) ||
          ref.isEmpty ||
          !const {
            a.Stage.sms,
            a.Stage.email,
            a.Stage.profile,
            a.Stage.pair,
            a.Stage.approval,
          }.contains(s.next))
        _deny();
      return _d.advance(s, ref);
    },
    accept: (n) {
      final valid = switch (s.next) {
        a.Stage.sms => n.next == a.Stage.email,
        a.Stage.email =>
          n.next ==
              (s.purpose == a.Purpose.login ? a.Stage.pin : a.Stage.profile),
        a.Stage.profile => n.next == a.Stage.pair,
        a.Stage.pair =>
          n.next == a.Stage.approval || n.next == a.Stage.registered,
        a.Stage.approval => n.next == a.Stage.registered,
        _ => false,
      };
      if (!valid || n.flow != s.flow || n.purpose != s.purpose) {
        _step = null;
        _deny();
      }
      _step = n;
    },
  );
  @override
  Future<void> resend(a.Step s, String? ref) => _run(() {
    if (!identical(s, _step) ||
        !const {a.Stage.sms, a.Stage.email}.contains(s.next) ||
        ref != null &&
            (ref.isEmpty ||
                s.next != a.Stage.email ||
                s.purpose == a.Purpose.login))
      _deny();
    return _d.resend(s, ref);
  });
  @override
  Future<void> cancel(String flow) async {
    if (flow.isEmpty || flow != _step?.flow) _deny();
    _cut(true);
    // If there was an outstanding call, _cut has retired this life. Do not
    // report successful cancellation or start another operation on those ports.
    if (_dead) _deny();
    try {
      await _run(() => _d.cancel(flow), net: false);
    } catch (_) {
      _retire();
      _deny();
    }
  }

  @override
  Future<void> bindLogin(a.Step s) => _run(() {
    if (!identical(s, _step) ||
        s.next != a.Stage.pin ||
        s.purpose != a.Purpose.login)
      _deny();
    _step = null;
    return _d.bindLogin(s);
  });
  @override
  Future<String> storePair(Uint8List x, Uint8List y) async {
    try {
      return await _run(
        () => _step?.next == a.Stage.pair ? _d.storePair(x, y) : _deny(),
      );
    } finally {
      x.fillRange(0, x.length, 0);
      y.fillRange(0, y.length, 0);
    }
  }

  void _admit(Stamp? s) {
    if (s == null || !_valid(s)) _deny();
    _session = s;
  }

  @override
  Future<Stamp?> takeRegistration(String flow) => _run(() {
    if (_step?.flow != flow || _step?.next != a.Stage.registered) _deny();
    _step = null;
    return _d.takeRegistration(flow);
  }, accept: _admit);
  @override
  Future<Reply> verify(Uint8List b, {required bool offline}) async {
    final t = _rev;
    var issued = false;
    try {
      if (b.length != 6 ||
          b.any((x) => x > 9) ||
          !mayType(offline: offline) ||
          !_live(t))
        _deny();
      return await _run(
        () {
          issued = true;
          _verifying = true;
          return _d.verify(b, offline: offline);
        },
        net: false,
        accept: (r) {
          if (r.answer == Answer.startOver) {
            if (r.restartRef == null || r.restartRef!.isEmpty) _deny();
            _session = null;
            _arm = r.restartRef;
          } else if (r.answer == Answer.open) {
            if (offline) _deny();
            _admit(r.stamp);
          }
        },
      );
    } catch (_) {
      if (issued) _retire();
      return const Reply(Answer.unavailable);
    } finally {
      if (issued) _verifying = false;
      b.fillRange(0, b.length, 0);
    }
  }

  @override
  Future<void> decide(Stamp s, String c, String b, bool yes) => _run(
    () => c.isEmpty || b.isEmpty ? _deny() : _d.decide(s, c, b, yes),
    actor: s,
  );
  @override
  Future<List<Device>> list(Stamp s) => _run(() => _d.list(s), actor: s);
  @override
  Future<void> apply(Stamp s, String id, int rev, Action a, String? n) => _run(
    () => id.isEmpty || rev <= 0 ? _deny() : _d.apply(s, id, rev, a, n),
    actor: s,
  );
}
