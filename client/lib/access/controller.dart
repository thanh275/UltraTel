import 'dart:typed_data';

enum Gate { sealed, pin, timed, remote, revoked, blank, opened }

enum Signal {
  background,
  networkLost,
  lock,
  revoke,
  credentialsChanged,
  logout,
}

enum Answer { unavailable, wrong, timed, locked, revoked, open, startOver }

final class Stamp {
  final String account, device, session;
  final int generation, epoch, pinEpoch;
  const Stamp(
    this.account,
    this.device,
    this.session,
    this.generation,
    this.epoch,
    this.pinEpoch,
  );
  bool get valid =>
      account.isNotEmpty &&
      device.isNotEmpty &&
      session.isNotEmpty &&
      generation > 0 &&
      epoch > 0 &&
      pinEpoch > 0;
}

final class Reply {
  final Answer answer;
  final Stamp? stamp;
  final String? restartRef;
  // Remaining duration from trusted control time, not the phone clock.
  final Duration? remaining;
  const Reply(this.answer, {this.stamp, this.restartRef, this.remaining});
}

abstract interface class GuardPort {
  // Must recheck binding, gate and authoritative policy before classifying.
  Future<Reply> verify(Uint8List digits, {required bool offline});
  bool mayRead(Stamp stamp);
  // Returns only a committed first session for the matching enrollment, once.
  Future<Stamp?> takeRegistration(String flow);
  bool mayType({required bool offline});
  bool mayRing();
  // Re-authenticate the device/session and revision at the boundary.
  bool currentControl(int revision, Gate next);
  void cover();
  void invalidateReads();
  void discardContent();
  void stopCall();
  void reconnectCallFor(Duration limit);
  // Atomically seal the command and prepare fresh local identity state before returning.
  Future<void> preserveRestart(String ref);
  bool get restartPending;
  Future<Stamp?> reconcileRestart();
}

final class AccessController {
  final GuardPort _port;
  AccessController(this._port);
  Gate _gate = Gate.sealed;
  final _elapsed = Stopwatch();
  Duration? _penalty;
  int _revision = 0;
  Uint8List? _input;
  int get digitCount => _inputLength;
  int _inputLength = 0;
  Duration? get remaining {
    final duration = _penalty;
    if (_gate != Gate.timed || duration == null) return null;
    final delta = duration - _elapsed.elapsed;
    return delta.isNegative ? Duration.zero : delta;
  }

  void clearInput() {
    final b = _input;
    _input = null;
    _inputLength = 0;
    if (b != null) b.fillRange(0, b.length, 0);
  }

  void backspace() {
    if (!canInput) {
      clearInput();
      return;
    }
    if (_inputLength > 0) _input![--_inputLength] = 0;
  }

  // The view only receives the number of occupied slots, never a PIN string.
  Future<void> digit(int number) async {
    if (!canInput) {
      clearInput();
      return;
    }
    if (number < 0 || number > 9) return;
    final b = _input ??= Uint8List(6);
    b[_inputLength++] = number;
    if (_inputLength == b.length) {
      _input = null;
      _inputLength = 0;
      try {
        await _submit(b);
      } finally {
        // Wipe the detached PIN even if _submit's initial canInput check throws.
        b.fillRange(0, b.length, 0);
      }
    }
  }

  Gate get gate => _gate;
  Stamp? _stamp;
  int _nonce = 0;
  bool _busy = false, _online = false, _inFront = false, _pending = false;
  bool get canRead {
    final stamp = _stamp, turn = _nonce;
    return stamp != null && _ownsRead(stamp, turn);
  }
  bool get canInput =>
      _inFront &&
      !_pending &&
      !_port.restartPending &&
      _gate == Gate.pin &&
      !_busy &&
      _port.mayType(offline: !_online);
  bool get canRing =>
      _online &&
      !_pending &&
      !_port.restartPending &&
      (_gate == Gate.pin ||
          _gate == Gate.opened ||
          (!_inFront && _gate == Gate.sealed)) &&
      _port.mayRing();
  bool get canAnswer => canRead;
  bool get showAccountActions =>
      _inFront &&
      !_pending &&
      !_port.restartPending &&
      (_gate == Gate.remote || _gate == Gate.timed);
  void _wipe(Gate target, {Duration? delay}) {
    clearInput();
    if (target != Gate.timed || delay != null || _gate != Gate.timed) {
      _elapsed
        ..stop()
        ..reset();
      _penalty = null;
      if (target == Gate.timed && delay != null && !delay.isNegative) {
        _penalty = delay;
        _elapsed.start();
      }
    }
    ++_nonce;
    _stamp = null;
    _gate = target;
    try {
      _port.cover();
    } finally {
      try {
        _port.invalidateReads();
      } finally {
        _port.discardContent();
      }
    }
  }

  void interrupt(Signal why) {
    if (why == Signal.networkLost) _online = false;
    if (why == Signal.background) _inFront = false;
    final revoked =
        _gate == Gate.revoked || why == Signal.revoke || why == Signal.logout;
    final remote = _gate == Gate.remote || why == Signal.lock;
    final next = revoked
        ? Gate.revoked
        : remote
        ? Gate.remote
        : _gate == Gate.timed
        ? Gate.timed
        : Gate.sealed;
    try {
      _wipe(next);
    } finally {
      if (revoked || remote) {
        _port.stopCall();
      } else if (why == Signal.networkLost) {
        _port.reconnectCallFor(const Duration(seconds: 30));
      }
    }
  }

  // Call only after re-reading control state; foreground by itself cannot open content.
  void foreground({required bool online}) {
    _inFront = true;
    _online = online;
    if (_gate == Gate.revoked || _gate == Gate.remote || _gate == Gate.timed)
      return;
    _wipe(_pending || _port.restartPending ? Gate.blank : Gate.pin);
  }

  // A timer cannot release a remote block. Only a fresh control snapshot may do so.
  void refreshBlock(Gate next, {required int revision, Duration? delay}) {
    if (revision <= _revision ||
        !_port.currentControl(revision, next) ||
        _gate == Gate.revoked ||
        !const {Gate.revoked, Gate.remote, Gate.timed, Gate.pin}.contains(next))
      return;
    _revision = revision;
    if (next == Gate.revoked || next == Gate.remote) {
      interrupt(next == Gate.revoked ? Signal.revoke : Signal.lock);
      return;
    }
    _wipe(_pending || _port.restartPending ? Gate.blank : next, delay: delay);
  }

  bool _admit(Stamp? s, int turn) {
    if (turn != _nonce || !_inFront ||
        !_online ||
        s == null ||
        !s.valid ||
        _pending ||
        _port.restartPending ||
        turn != _nonce || !_port.mayRead(s) || turn != _nonce)
      return false;
    _stamp = s;
    _gate = Gate.opened;
    return true;
  }

  Future<void> _submit(Uint8List digits) async {
    if (!canInput || digits.length != 6 || digits.any((v) => v > 9)) {
      digits.fillRange(0, digits.length, 0);
      return;
    }
    final token = ++_nonce;
    _busy = true;
    try {
      final reply = await _port.verify(digits, offline: !_online);
      digits.fillRange(0, digits.length, 0);
      if (reply.answer == Answer.startOver) {
        // No old screen even if a lock arrived while authorization was in flight.
        _pending = true;
        _wipe(
          _gate == Gate.revoked || _gate == Gate.remote
              ? _gate
              : _inFront
              ? Gate.blank
              : Gate.sealed,
        );
        _port.stopCall();
        final ref = reply.restartRef;
        if (ref != null && ref.isNotEmpty) await _port.preserveRestart(ref);
        return;
      }
      if (token != _nonce || !_inFront) return;
      switch (reply.answer) {
        case Answer.open:
          if (!_admit(reply.stamp, token) && token == _nonce) _wipe(Gate.sealed);
        case Answer.locked:
          interrupt(Signal.lock);
        case Answer.revoked:
          interrupt(Signal.revoke);
        case Answer.timed:
          _wipe(Gate.timed, delay: reply.remaining);
        case Answer.wrong:
          _wipe(
            reply.remaining == null ? Gate.pin : Gate.timed,
            delay: reply.remaining,
          );
        case Answer.unavailable:
          _wipe(Gate.sealed);
        case Answer.startOver:
          break;
      }
    } finally {
      digits.fillRange(0, digits.length, 0);
      _busy = false;
    }
  }

  // Only a fresh controller for the new account can accept its first session.
  Future<void> completeEnrollment(String flow) async {
    if (flow.isEmpty ||
        _busy ||
        !_inFront ||
        !_online ||
        _pending ||
        _port.restartPending ||
        _gate != Gate.pin ||
        _stamp != null)
      return;
    clearInput();
    final token = ++_nonce;
    _busy = true;
    try {
      final verified = await _port.takeRegistration(flow);
      if (!_admit(verified, token) && token == _nonce) _wipe(Gate.sealed);
    } finally {
      _busy = false;
    }
  }

  Future<void> reconcile() async {
    if (_busy || !_online || !(_pending || _port.restartPending)) return;
    final token = ++_nonce;
    _busy = true;
    try {
      final verified = await _port.reconcileRestart();
      if (token != _nonce ||
          verified == null ||
          _port.restartPending ||
          !verified.valid || token != _nonce)
        return;
      _pending = false;
      if (_gate == Gate.blank && !_admit(verified, token) && token == _nonce) {
        _wipe(Gate.sealed);
      }
    } finally {
      _busy = false;
    }
  }

  // mayRead and restartPending may synchronously retire or replace a lease.
  bool _sameRead(Stamp stamp, int turn) =>
      turn == _nonce && identical(stamp, _stamp) && stamp.valid &&
      _inFront && _online && !_pending && _gate == Gate.opened;

  bool _ownsRead(Stamp stamp, int turn) =>
      _sameRead(stamp, turn) && !_port.restartPending &&
      _sameRead(stamp, turn) && _port.mayRead(stamp) && _sameRead(stamp, turn);

  bool Function(Stamp?, int) bindDataRead() {
    final stamp = _stamp, turn = _nonce;
    // Synchronous projection has no supplied credential. An asynchronous
    // operation must carry the exact Stamp admitted for this device turn.
    return (candidate, generation) => stamp != null &&
        (candidate == null || identical(stamp, candidate)) &&
        stamp.generation == generation && _ownsRead(stamp, turn);
  }

  // Local cancellation fence only. It never grants read permission, invokes
  // a device callback, or exposes a Stamp. Also check canRead / read at use.
  bool Function() bindReadTurn() {
    final stamp = _stamp, turn = _nonce;
    return () => stamp != null && _sameRead(stamp, turn);
  }

  // Read-only predicate: never expose the stamp or accept a replacement
  // merely because the new account happens to have the same generation.
  bool Function(int) bindProjection() {
    final stamp = _stamp, turn = _nonce;
    return (generation) => stamp != null && generation == stamp.generation &&
        _ownsRead(stamp, turn);
  }

  // No read starts without current authority; a response cannot repaint a later epoch.
  Future<void> read<T>(
    Future<T> Function(Stamp) fetch,
    void Function(T) present,
    void Function(T) dispose,
  ) async {
    final stamp = _stamp, token = _nonce;
    if (stamp == null || !_ownsRead(stamp, token)) return;
    final value = await fetch(stamp);
    if (!_ownsRead(stamp, token)) {
      dispose(value);
      return;
    }
    present(value);
  }
}
