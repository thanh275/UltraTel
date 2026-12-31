import 'dart:async';

import '../access/controller.dart';
import '../alerts/controller.dart';
import '../chat/session.dart';
import 'history.dart';
import 'media.dart';

// @K1a K1b K1h K2a
final class Incoming {
  final String id, caller, mode;
  final int revision;
  final bool group;
  const Incoming(
    this.id,
    this.caller,
    this.mode,
    this.revision, {
    this.group = false,
  });
}

// @K1b K1c K1d K1g K2a K2b K2d
final class Participant {
  final String id, role;
  final bool mic, camera;
  const Participant(this.id, this.role, this.mic, this.camera);
}

final class CallState {
  final String call, room, mode, phase;
  final int revision, seat;
  final bool group;
  final String? requester;
  final List<Participant> participants;
  const CallState(
    this.call,
    this.room,
    this.mode,
    this.phase,
    this.revision,
    this.seat,
    this.group, {
    this.requester,
    this.participants = const [],
  });
  Map<String, Object> get ref => {'call': call, 'revision': revision};
  Map<String, Object> get leg => {'call': call, 'seat': seat};
}

// @K1a K1b K1h K1g K1d
final class CallsController {
  final ChatSession session;
  final AlertController alerts;
  final CallPort port;
  final Stage stage;
  final CallLog log;
  CallState? _now;
  final Map<String, Incoming> _waiting = {};
  int _ringSerial = 0;
  final _elapsed = Stopwatch(), _loss = Stopwatch();
  Timer? _timeout, _expiry, _renewal;
  Lease? _lease;
  int _turn = 0, _grants = 0, _leg = 0, _life = 0, _control = 0;
  int _floor = 0, _quality = 0;
  Object? _openingPip, _closeWhenIdle, _pipSurface;
  bool _pipBusy = false;
  Object? _switching;
  int _duringSwitch = 0;
  int _seatLife = 0, _recoveryLife = 0;
  int? _lockCamera;
  bool _camera = false, _mic = false, _covered = false;
  Object? _restoreAttempt;
  int _leaseGrant = 0;
  int? _pendingGrant;
  void Function()? _dueBeat;
  Duration _budget = Duration.zero;

  // A loss of adapter protection affects the installed handle too. A short
  // lifetime returned for a different candidate, on its own, does not.
  bool _checkProtection({int? request}) {
    final active = _lease, leg = _leg, installed = _leaseGrant;
    var safe = false;
    try {
      safe = port.protectedMedia;
      return safe;
    } finally {
      if (!safe && active != null && installed == _leaseGrant && _owns(active, leg)) {
        final keep = _pendingGrant == _grants && request != _grants && installed != _grants;
        _dropMedia(keepRequest: keep);
      }
    }
  }
  // Never consult an adapter on behalf of an operation already superseded.
  bool _readableFor(bool Function() owns, {bool media = false}) {
    if (!owns()) return false;
    try {
      return session.open && owns() && (!media || _checkProtection()) && owns();
    } catch (_) {
      if (!owns()) return false;
      rethrow;
    }
  }

  bool _same(CallState x, int turn, int leg, int epoch) =>
      turn == _turn && leg == _leg && epoch == session.epoch &&
      _now?.call == x.call && _now?.seat == x.seat;

  bool _owns(Lease v, int leg) =>
      leg == _leg && identical(_lease, v) &&
      _now?.call == v.call && _now?.seat == v.seat;
  // The adapter is the authority. Its duration is bounded from the start
  // of the sample, not from the end of the subsequent callbacks.
  final Stopwatch _mediaClock = Stopwatch()..start();
  Duration _leaseUntil = Duration.zero;
  Duration _earlier(Duration a, Duration b) => a < b ? a : b;
  bool _inTime(Duration end) => _mediaClock.elapsed < end;
  Duration _sampleEnd(Lease lease, bool Function() owns, {int? candidate}) {
    bool secure() => candidate == null ? port.protectedMedia : _checkProtection(request: candidate);
    if (!owns() || !secure() || !owns()) return Duration.zero;
    final started = _mediaClock.elapsed;
    final left = port.remaining(lease);
    if (!owns() || !secure() || !owns() || left <= Duration.zero ||
        left > const Duration(seconds: 20)) return Duration.zero;
    final end = started + left;
    if (identical(lease, _lease)) {
      if (end < _leaseUntil) {
        _leaseUntil = end;
        _armExpiry(lease, _leg, _leaseGrant);
      }
      return _leaseUntil;
    }
    return end;
  }

  void _armExpiry(Lease v, int leg, int n) {
    if (!_owns(v, leg) || n != _leaseGrant) return;
    _expiry?.cancel();
    late final Timer scheduled;
    scheduled = Timer(_leaseUntil - _mediaClock.elapsed, () {
      if (!identical(_expiry, scheduled) || !_owns(v, leg) || _leaseGrant != n) return;
      final keep = _pendingGrant == _grants && n != _grants;
      final owner = _seatLife, lifeAtDrop = _life, turnAtDrop = _turn;
      final epochAtDrop = session.epoch, after = keep ? leg : leg + 1;
      final expectedGrant = _grants + (keep ? 0 : 1);
      bool dropped() => owner == _seatLife && _leg == after && _lease == null &&
          _now?.call == v.call && _now?.seat == v.seat &&
          expectedGrant == _grants && lifeAtDrop == _life &&
          turnAtDrop == _turn && epochAtDrop == session.epoch;
      try {
        _dropMedia(keepRequest: keep);
        if (dropped()) port.suspend();
      } catch (_) {
        if (!dropped()) return;
        rethrow;
      }
    });
    _expiry = scheduled;
  }

  bool _stillUsable(Lease lease, int leg) {
    final installed = _leaseGrant;
    bool owns() => installed == _leaseGrant && _owns(lease, leg);
    if (!owns()) return false;
    try {
      var ok = false;
      try {
        if (lease.epoch < _floor || !_inTime(_leaseUntil)) return false;
        final end = _sampleEnd(lease, owns);
        if (!owns()) return false;
        ok = lease.epoch >= _floor && _inTime(end) && _inTime(_leaseUntil);
        return ok;
      } finally {
        if (!ok && owns()) {
          _dropMedia(keepRequest: _leaseGrant != _grants && _pendingGrant == _grants);
        }
      }
    } catch (_) {
      if (!owns()) return false;
      rethrow;
    }
  }

  CallsController(this.session, this.alerts, this.port)
    : stage = Stage(port),
      log = CallLog(session) {
    session.attach(_wipe);
  }
  void _wipe() {
    ++_control;
    // A chat lock is not a revocation of the ongoing voice leg.
    log.clear();
    _covered = true;
    final x = _now;
    if (x != null) {
      _now = CallState(
        x.call,
        x.room,
        x.mode,
        x.phase,
        x.revision,
        x.seat,
        x.group,
      );
    }
  }

  bool ownsEventSeat(String id, int seat) =>
      seat > 0 && seat <= 9007199254740991 &&
      _now?.call == id && _now?.seat == seat;
  CallState? get current => session.open ? _now : null;
  Duration get duration => _elapsed.elapsed;
  bool get needsPin => !alerts.canAnswer;
  bool get reconnecting => _loss.isRunning;
  bool incoming(Incoming x) {
    final prior = _waiting[x.id];
    if (x.id.trim().isEmpty ||
        x.caller.trim().isEmpty ||
        (x.mode != 'audio' && x.mode != 'video') ||
        x.revision <= 0 ||
        x.id == _now?.call ||
        (prior?.revision ?? 0) >= x.revision) {
      return false;
    }
    final serial = _ringSerial, life = _life, epoch = session.epoch;
    bool owns() =>
        serial == _ringSerial && life == _life && epoch == session.epoch &&
        identical(_waiting[x.id], prior) && _now?.call != x.id;
    bool eligible() =>
        owns() && session.gate.canRing && owns() &&
        port.validRing(x.id, x.revision) && owns() &&
        session.gate.canRing && owns();
    try {
      if (!eligible()) return false;
      final name = alerts.deliverAlert(
        'ring',
        authorized: true,
        locale: 'vi',
        caller: x.caller,
      );
      if (!owns() || name == null || name.isEmpty || !eligible()) return false;
      ++_ringSerial;
      _waiting[x.id] = x;
      return true;
    } catch (_) {
      if (!owns()) return false;
      rethrow;
    }
  }

  Incoming? get pendingRing {
    try {
      for (final id in _waiting.keys.toList(growable: false)) {
        final ring = prompt(id);
        if (ring != null) return ring;
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  Incoming? prompt(String id) {
    final x = _waiting[id];
    if (x == null || id.trim().isEmpty || x.caller.trim().isEmpty ||
        (x.mode != 'audio' && x.mode != 'video') ||
        x.revision <= 0 || _now?.call == id) {
      return null;
    }
    final serial = _ringSerial, life = _life, epoch = session.epoch;
    bool owns() =>
        serial == _ringSerial && life == _life && epoch == session.epoch &&
        identical(_waiting[id], x) && _now?.call != id;
    try {
      return owns() && session.gate.canRing && owns() &&
              port.validRing(id, x.revision) && owns() &&
              session.gate.canRing && owns()
          ? x
          : null;
    } catch (_) {
      if (!owns()) return null;
      rethrow;
    }
  }

  void silence(String id) {
    ++_ringSerial;
    _waiting.remove(id);
    port.silence(id);
  }

  Future<bool> decline(String id) async {
    final x = prompt(id);
    if (x == null) return false;
    silence(id);
    return await port.send<int>('declineCall', {
          'call': id,
          'revision': x.revision,
        }, port.nextOperation()) !=
        null;
  }

  // @K1a K1b K1g K2a K2d
  Future<bool> start(String room, String mode) =>
      enter('startCall', {'room': room, 'mode': mode});
  Future<bool> answer(String id, {bool endCurrent = false}) async {
    final x = prompt(id);
    if (x == null || needsPin) return false;
    return enter(x.group ? 'joinCallRoom' : 'answerCall', {
      'call': id,
      'revision': x.revision,
    }, replace: endCurrent);
  }

  Future<bool> enter(
    String op,
    Map<String, Object> data, {
    bool replace = false,
  }) async {
    if (_switching != null) return false;
    final prior = _now, before = _turn, priorSeat = _seatLife;
    bool ownsSeat() => _switching == null && priorSeat == _seatLife;
    final epoch = session.epoch, leg = _leg, life = _life;
    bool initial() => epoch == session.epoch && before == _turn && leg == _leg &&
        ownsSeat() && life == _life && identical(_now, prior);
    final Map<String, Object> frozen;
    try {
      frozen = Map<String, Object>.unmodifiable(data);
    } catch (_) {
      if (!initial()) return false;
      rethrow;
    }
    if (!_readableFor(initial, media: true) || prior != null && !replace ||
        prior != null && op != 'joinCallRoom' && op != 'answerCall') return false;
    final expected = frozen['call'];
    if (expected != null && expected is! String) return false;
    final t = ++_turn;
    bool owns() => ownsSeat() && epoch == session.epoch && t == _turn &&
        leg == _leg && life == _life;
    bool valid() => _readableFor(owns, media: true);
    final CallState? next;
    try {
      final operation = port.nextOperation();
      if (!valid()) return false;
      next = await session.submit<CallState>(op, {
        ...frozen,
        if (prior != null) 'replace': prior.call,
      }, id: operation);
    } catch (_) {
      if (!owns() || !valid()) return false;
      rethrow;
    }
    if (next == null || next.seat <= 0 || next.phase == 'ended' ||
        expected != null && next.call != expected || !valid())
      return false;
    if (prior != null && !_cleanBinding(true, epoch)) return false;
    final owner = t + (prior == null ? 0 : 1);
    final generation = leg + (prior == null ? 0 : 1);
    final expectedLife = life + (prior == null ? 0 : 1);
    bool vacant() => epoch == session.epoch && owner == _turn && generation == _leg &&
        expectedLife == _life && _now == null;
    bool ready() => _readableFor(vacant, media: true);
    if (!ready()) return false;
    try {
      silence(next.call);
    } catch (_) {
      if (!(ready())) return false;
      rethrow;
    }
    if (!ready()) return false;
    final binding = _seatLife + 1;
    if (!_bindNew(next, epoch)) return false;
    final CallState boundCall = next;
    int? preparing;
    bool active() => _readableFor(() => (preparing == null || preparing == _grants) &&
        expectedLife == _life &&
        binding == _seatLife && _same(boundCall, owner, generation, epoch));
    if (!active()) return false;
    if (next.group || next.phase != 'ringing') {
      preparing = _grants + (_lease == null ? 1 : 0);
      try {
        await prepare(next.call);
      } catch (_) {
        if (!active()) return false;
        rethrow;
      }
    }
    return active();
  }

  // @K1c K1e H4a K2b K2d
  bool acceptState(CallState next) {
    final t = _turn, epoch = session.epoch, life = _life;
    var leg = _leg;
    final old = _now;
    if (_switching != null || old == null) return false;
    final retained = session.gate.bindReadTurn();
    bool ownsState() => retained() && life == _life &&
        _same(old, t, leg, epoch) && identical(_now, old);
    bool valid() => _readableFor(ownsState);
    if (!valid() ||
        next.call != old.call || next.room != old.room || next.group != old.group ||
        next.call.isEmpty || next.call.runes.length > 192 || next.room.isEmpty ||
        next.room.runes.length > 192 || next.seat < 0 ||
        next.revision < 1 || next.revision < old.revision ||
        !const {'audio', 'video'}.contains(next.mode) ||
        !const {'ringing', 'connecting', 'active', 'reconnecting', 'ended'}.contains(next.phase))
      return false;
    if (next.phase == 'ended' || next.seat <= 0) {
      stopCall();
      return false;
    }
    final priorOwner = _seatLife;
    final transfer = old.seat == next.seat ? null : Object();
    bool moving() => identical(_switching, transfer) && priorOwner == _seatLife &&
        _now?.call == old.call && _now?.seat == old.seat;
    final recovery = _timeout;
    bool request() => moving() && retained() && life == _life && leg == _leg &&
        epoch == session.epoch && _turn == t && identical(_now, old) &&
        identical(recovery, _timeout);
    var redacted = false;
    if (transfer != null) {
      _duringSwitch = _floor;
      _switching = transfer;
    }
    try {
      if (transfer != null) {
        ++leg;
        try {
          _dropMedia();
        } catch (_) {
          if (!(valid())) return false;
          rethrow;
        }
        if (!valid()) return false;
      }
      if (next.mode != 'video') {
        if (old.mode == 'video' || _camera) ++_control;
        _camera = false;
        try {
          try {
            if (stage.pip || _openingPip != null) _leavePip();
          } finally {
            if (ownsState() && !_camera) port.camera(false);
          }
        } catch (_) {
          if (!valid()) return false;
          rethrow;
        }
        if (!valid()) return false;
      }
      if (transfer != null) {
        // Only a completed bind can transfer this seat. A display wipe can
        // redact the retained leg, but must not leave the adapter on another seat.
        try {
          port.bind(next.call, next.seat);
        } catch (_) {
          if (!moving()) return false;
          final report = request();
          if (leg != _leg || !identical(recovery, _timeout) ||
              !_cleanBinding(report, epoch)) return false;
          rethrow;
        }
        if (!moving()) return false;
        redacted = !request();
        // The interrupted call retains its own deadline, even across a bind.
        _restoreAttempt = null;
        ++_seatLife;
        _floor = _duringSwitch;
      }
      _now = redacted
          ? CallState(next.call, next.room, next.mode, next.phase,
              next.revision, next.seat, next.group)
          : next;
    } finally {
      if (transfer != null && identical(transfer, _switching)) {
        if (_duringSwitch > _floor) _floor = _duringSwitch;
        _duringSwitch = 0;
        _switching = null;
      }
    }
    if (redacted) return false;
    // An active room may have other connected seats but not this one.
    if (next.phase == 'active' && !_elapsed.isRunning) {
      final lease = _lease, installed = _leaseGrant;
      bool current() => identical(_now, next) && _same(next, t, leg, epoch) &&
          life == _life && installed == _leaseGrant && identical(lease, _lease);
      if (lease != null && _confirmed(lease, leg, current)) _elapsed.start();
      if (!current()) return false;
    }
    return true;
  }

  Future<bool> video(String action) async {
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final old = _now, priorControl = _control;
    if (old == null || _switching != null || !_readableFor(() =>
        _switching == null && priorControl == _control &&
        !reconnecting && life == _life && identical(old, _now) &&
        _same(old, t, leg, epoch))) return false;
    final command = ++_control, owner = _seatLife;
    bool stateOwner() => _readableFor(() => owner == _seatLife &&
        life == _life && _same(old, t, leg, epoch));
    bool valid() => _readableFor(() => !reconnecting && command == _control &&
        life == _life && _same(old, t, leg, epoch));
    var expectedControl = command;
    try {
      if (action == 'micOn' && !port.localAccess('input') ||
          action == 'cameraOn' &&
              (old.mode != 'video' || _covered || !port.localAccess('camera')) ||
          !valid()) return false;
      if (action == 'cameraOff' || action == 'audio') {
        _camera = false;
        port.camera(false);
      }
      if (action == 'micOff') {
        _mic = false;
        port.audio(false);
      }
      if (!valid()) return false;
      final operation = port.nextOperation();
      if (!valid()) return false;
      final CallState? next;
      try {
        next = await session.submit<CallState>('controlCall', {
          ...old.ref,
          'action': action,
        }, id: operation);
      } catch (_) {
        if (!(valid())) return false;
        rethrow;
      }
      if (next == null || !stateOwner()) return false;
      // Accept authoritative revisions before considering the old intent.
      final stillRequested = command == _control && leg == _leg && !reconnecting;
      final reducing = next.mode != 'video' && (_now?.mode == 'video' || _camera);
      final accepted = command + (reducing ? 1 : 0);
      expectedControl = accepted;
      if (!acceptState(next) || !stillRequested || owner != _seatLife) return false;
      final CallState acceptedCall = next;
      int? renewing;
      bool fresh() => _readableFor(() => (renewing == null || renewing == _grants) &&
          owner == _seatLife && accepted == _control &&
          life == _life && _same(acceptedCall, t, leg, epoch) && !reconnecting);
      if (!fresh()) return false;
      if (action == 'micOn') {
        if (!port.localAccess('input') || !fresh())
          return false;
      }
      if (action == 'cameraOn') {
        if (next.mode != 'video' || !port.localAccess('camera') ||
            _covered || !valid()) return false;
      }
      final bool ok;
      renewing = _grants + 1;
      try {
        ok = await _renew(origin: fresh, micOn: action == 'micOn',
            cameraOn: action == 'cameraOn');
      } catch (_) {
        if (!fresh()) return false;
        rethrow;
      }
      return ok && fresh();
    } catch (_) {
      if (life != _life || !_same(old, t, leg, epoch) || expectedControl != _control) return false;
      rethrow;
    }
  }

  Future<bool> toggleCamera(bool on) => video(on ? 'cameraOn' : 'cameraOff');
  Future<bool> microphone(bool on) => video(on ? 'micOn' : 'micOff');
  void muted() {
    final command = ++_control, seat = _seatLife, leg = _leg;
    final life = _life, turn = _turn, epoch = session.epoch;
    _mic = false;
    _whenOwned(() => command == _control && seat == _seatLife && leg == _leg &&
        life == _life && turn == _turn && epoch == session.epoch, () => port.audio(false));
  }

  // @H4a H4c K1c K1d K1h
  void _dropMedia({bool keepRequest = false}) {
    if (!keepRequest) {
      ++_leg;
      ++_control;
      ++_grants;
    }
    _dueBeat = null;
    if (!keepRequest) _pendingGrant = null;
    final leg = _leg;
    _renewal?.cancel();
    _expiry?.cancel();
    final v = _lease;
    _lease = null;
    _mic = _camera = false;
    try {
      _leavePip();
    } finally {
      try {
        if (leg == _leg && _lease == null) port.camera(false);
      } finally {
        try {
          if (leg == _leg && _lease == null) port.audio(false);
        } finally {
          if (v != null && !identical(v, _lease)) port.release(v);
        }
      }
    }
  }

  // Fallback adapter calls can themselves change the owning seat, then throw.
  // Use only local predicates; the error check must not re-enter the adapter.
  void _whenOwned(bool Function() owns, void Function() effect) {
    if (!owns()) return;
    try {
      effect();
    } catch (_) {
      if (owns()) rethrow;
    }
  }

  Future<bool> prepare(String call) async {
    final x = _now;
    if (_switching != null || x == null || x.call != call || reconnecting) return false;
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final current = _lease;
    if (current != null) {
      final ticket = _grants;
      bool retained() => _same(x, t, leg, epoch) && life == _life &&
          ticket == _grants && _owns(current, leg) && !reconnecting;
      try {
        return retained() && _stillUsable(current, leg) && retained();
      } catch (_) {
        if (!retained()) return false;
        rethrow;
      }
    }
    final grant = _grants + 1;
    bool valid() => _same(x, t, leg, epoch) && life == _life &&
        grant == _grants && !reconnecting;
    try {
      final ok = await renew();
      return ok && valid();
    } catch (_) {
      _whenOwned(() => valid() && _lease == null, () => port.suspend());
      return false;
    }
  }

  Future<bool> renew({bool duringRecovery = false}) =>
      _renew(duringRecovery: duringRecovery);

  Future<bool> _renew({bool duringRecovery = false, bool Function()? origin,
      bool Function()? beatLife, bool Function()? beatSource, Lease? previousBeat,
      bool micOn = false, bool cameraOn = false}) async {
    final x = _now;
    if (_switching != null || x == null || reconnecting && !duringRecovery) return false;
    // The media leg survives hiding chat. Revoke on a fresh seat, grant
    // request, expiry, reconnect, end or recheck, not on visibility alone.
    final leg = _leg, n = ++_grants, previousLease = _lease;
    final previousGrant = _leaseGrant;
    final recovery = _timeout, life = _life, epoch = session.epoch, turn = _turn;
    var transferred = false;
    Lease? loan;
    int? loanGrant;
    bool loanCurrent() => loan == null ||
        identical(loan, _lease) && loanGrant == _leaseGrant;
    bool sameGrant() => n == _grants && leg == _leg && _switching == null &&
        x.call == _now?.call && x.seat == _now?.seat &&
        (beatLife == null || beatLife()) &&
        (transferred || loanCurrent() && (beatSource == null || beatSource())) &&
        (!duringRecovery || identical(_timeout, recovery) && life == _life &&
            epoch == session.epoch && turn == _turn) &&
        (!reconnecting || duringRecovery && _loss.elapsed < _budget);
    bool valid() => sameGrant() && (origin == null || origin()) && sameGrant();
    // Protection belongs to the installed leg, not to the response shape.
    bool protectedRequest() {
      if (!sameGrant()) return false;
      try {
        return _checkProtection(request: n) && valid();
      } catch (_) {
        if (!sameGrant()) return false;
        rethrow;
      }
    }
    // A newer request can supersede this request without replacing the
    // installation. Only the identity of that installation matters here.
    void checkPrior() {
      if (transferred || previousLease == null || previousGrant != _leaseGrant ||
          !_owns(previousLease, leg)) return;
      try {
        _checkProtection(request: n);
      } catch (_) {
        if (sameGrant() && previousGrant == _leaseGrant &&
            _owns(previousLease, leg)) rethrow;
      }
    }
    _pendingGrant = n;
    try {
      final Lease? v;
      try {
        if (!protectedRequest()) return false;
        final operation = port.nextOperation();
        if (!protectedRequest()) return false;
        v = await port.send<Lease>('issueCallGrant', x.leg, operation);
      } catch (_) {
        if (!protectedRequest()) return false;
        rethrow;
      }
      if (v == null) return false;
      // The existing lease is owned by its original cleanup path, even if
      // that path runs from remaining() or install() and clears _lease.
      final borrowed = identical(v, _lease);
      if (!borrowed && identical(v, previousLease)) return false;
      if (borrowed) {
        loan = v;
        loanGrant = _leaseGrant;
      }
      bool installed = false, confirmed = false;
      final priorControl = _control;
      try {
        try {
          if (!protectedRequest() || v.call != x.call || v.seat != x.seat) return false;
          Duration end;
          if (borrowed) {
            // A rejected sample of the installed handle is a revocation,
            // not merely a failed request for a different lease.
            if (!loanCurrent() || !_stillUsable(v, leg) || !valid()) return false;
            end = _leaseUntil;
          } else {
            if (v.epoch < _floor || v.epoch < (_lease?.epoch ?? 0)) return false;
            end = _sampleEnd(v, valid, candidate: n);
            if (!_inTime(end) || !valid()) return false;
          }
          if (previousBeat != null && !identical(v, previousBeat) &&
              (!_stillUsable(previousBeat, leg) || !valid())) return false;
          if (borrowed) end = _earlier(end, _leaseUntil);
          if (!_inTime(end) || previousBeat != null && !_inTime(_leaseUntil)) {
            if ((borrowed || previousBeat != null) && !_inTime(_leaseUntil) &&
                sameGrant() && identical(_lease, borrowed ? v : previousBeat)) {
              _dropMedia(keepRequest: n == _pendingGrant);
            }
            return false;
          }
          if (!port.install(v)) return false;
          // The adapter has installed v. A changed UI intent cannot undo its limits.
          bool sameLeg() => leg == _leg && x.call == _now?.call &&
              x.seat == _now?.seat && _switching == null;
          bool currentInstall() => sameLeg() && loanCurrent();
          if (!currentInstall()) return false;
          if (v.epoch > _floor) _floor = v.epoch;
          bool sourceInTime() => previousBeat == null || _inTime(_leaseUntil);
          var secure = false, accepted = false;
          try {
            end = _earlier(end, _sampleEnd(v, currentInstall));
            secure = _inTime(end);
            final requested = secure && valid();
            if (borrowed) end = _earlier(end, _leaseUntil);
            secure = _inTime(end);
            accepted = requested && sourceInTime() && secure;
          } finally {
            secure = secure && _inTime(end);
            accepted = accepted && secure && sourceInTime();
            final previous = _lease;
            final superseded = !accepted && previous != null && previous.epoch < _floor;
            if (currentInstall() && (!secure || superseded)) {
              if (identical(previous, v)) installed = true;
              _dropMedia(keepRequest: n != _grants);
            } else if (currentInstall() && !accepted) {
              try {
                if (!v.camera) {
                  _camera = false;
                  port.camera(false);
                }
              } finally {
                if (currentInstall() && !v.mic) {
                  _mic = false;
                  port.audio(false);
                }
              }
            }
          }
          if (!accepted || !currentInstall()) return false;
          if (!_inTime(end) || !sourceInTime()) {
            if (currentInstall()) _dropMedia(keepRequest: n != _grants);
            return false;
          }
          final old = _lease;
          _lease = v;
          _leaseUntil = end;
          transferred = true;
          _leaseGrant = n;
          _dueBeat = null;
          installed = true;
          final Lease renewed = v;
          _renewal?.cancel();
          _armExpiry(v, leg, n);
          final ttl = end - _mediaClock.elapsed;
          if (ttl > const Duration(seconds: 2)) {
            _renewal = Timer(ttl ~/ 2, () {
              if (!_owns(renewed, leg) || _leaseGrant != n) return;
              final tickLife = _life, tickEpoch = session.epoch, tickTurn = _turn;
              void beat() {
                if (tickLife == _life && tickEpoch == session.epoch && tickTurn == _turn &&
                    _owns(renewed, leg) && _leaseGrant == n && !reconnecting) {
                  unawaited(_heartbeat(renewed));
                }
              }
              if (_pendingGrant == _grants) {
                _dueBeat = beat;
              } else {
                beat();
              }
            });
          }
          final control = priorControl;
          bool owns() => _leaseGrant == n && _owns(renewed, leg);
          bool fresh() => owns() && control == _control && _inTime(_leaseUntil) &&
              valid() && control == _control && owns() && _stillUsable(renewed, leg) &&
              valid() && control == _control && owns() && _inTime(_leaseUntil);
          var released = false;
          var audioDone = false;
          // Reductions belong to the installed lease, not to a UI command.
          try {
            if (old != null && !identical(old, v)) port.release(old);
            released = true;
          } finally {
            try {
              if (owns()) {
                var audio = false;
                try {
                  audio = v.mic && (_mic || micOn) && port.localAccess('input');
                } finally {
                  if (!audio && owns()) {
                    _mic = false;
                    port.audio(false);
                  }
                }
                if (released && audio && fresh() && (_mic || micOn) && _inTime(_leaseUntil)) {
                  _mic = true;
                  port.audio(true);
                }
              }
              audioDone = true;
            } finally {
              if (owns()) {
                var camera = false;
                try {
                  camera = v.camera && (_camera || cameraOn) && port.localAccess('camera') &&
                      (!_covered || stage.pip) && _now?.mode == 'video';
                } finally {
                  if (!camera && owns()) {
                    _camera = false;
                    port.camera(false);
                  }
                }
                if (released && audioDone && camera && fresh() && (_camera || cameraOn) &&
                    (!_covered || stage.pip) && _now?.mode == 'video' && _inTime(_leaseUntil)) {
                  _camera = true;
                  port.camera(true);
                }
              }
            }
          }
          confirmed = fresh();
          return confirmed;
        } finally {
          // A failed device callback or superseding UI request can bypass
          // fresh(). The installed grant still owns its protection checks.
          if (transferred && !confirmed && _leaseGrant == n && _owns(v, leg)) {
            _stillUsable(v, leg);
          }
          if (!borrowed && !installed && !identical(_lease, v)) {
            try {
              checkPrior();
            } finally {
              if (!identical(_lease, v)) port.release(v);
            }
          }
        }
      } catch (_) {
        if (!valid() || priorControl != _control || installed && !_owns(v, leg)) return false;
        rethrow;
      }
    } finally {
      // Includes null, exceptions, a superseding request, borrowed handles,
      // and protection lost while releasing a separate candidate.
      try {
        checkPrior();
      } finally {
        if (_pendingGrant == n) {
          _pendingGrant = null;
          final beat = _dueBeat;
          _dueBeat = null;
          if (n == _grants) beat?.call();
        }
      }
    }
  }

  Future<void> _heartbeat(Lease current) async {
    final x = _now;
    if (x == null) return;
    final leg = _leg, life = _life, epoch = session.epoch, turn = _turn;
    final sourceGrant = _leaseGrant;
    bool alive() => !reconnecting && life == _life && epoch == session.epoch &&
        turn == _turn && leg == _leg && _now?.call == x.call && _now?.seat == x.seat;
    bool source() => alive() && sourceGrant == _leaseGrant &&
        _owns(current, leg) && _inTime(_leaseUntil);
    Future<void> finishBeat() async {
      if (!source()) return;
      final request = _grants + 1;
      try {
        await _renew(beatLife: alive, beatSource: source, previousBeat: current);
      } catch (_) {
        _whenOwned(() => source() && request == _grants, () => port.suspend());
      }
    }
    void continueBeat() {
      if (!source()) return;
      if (_pendingGrant == _grants) {
        _dueBeat = continueBeat;
      } else {
        unawaited(finishBeat());
      }
    }
    try {
      if (!source() || !await _signal('connected', heartbeat: sourceGrant) || !source()) return;
      continueBeat();
    } catch (_) {
      _whenOwned(() => source() && _pendingGrant == null, () => port.suspend());
    }
  }

  Future<bool> release() async {
    final v = _lease;
    if (v == null) {
      ++_grants;
      ++_control;
      _camera = _mic = false;
      return false;
    }
    final t = _turn, leg = _leg + 1, epoch = session.epoch, life = _life;
    final grant = _grants + 1;
    bool valid() => grant == _grants && t == _turn && leg == _leg && epoch == session.epoch &&
        life == _life && _lease == null && _now?.call == v.call &&
        _now?.seat == v.seat;
    final int? ack;
    try {
      _dropMedia();
      if (!valid()) return false;
      final operation = port.nextOperation();
      if (!valid()) return false;
      ack = await port.send<int>('revokeCallGrant', {
        'call': v.call,
        'seat': v.seat,
        'epoch': v.epoch,
      }, operation);
    } catch (_) {
      if (!(valid())) return false;
      rethrow;
    }
    return ack != null && valid();
  }

  // @H4b K1e
  Future<bool> report(int rtt, int jitter, int loss, int kbps) async {
    final x = _now;
    final v = _lease;
    if (x == null || v == null) return false;
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final sample = ++_quality, installed = _leaseGrant;
    bool owns() => sample == _quality && life == _life && installed == _leaseGrant &&
        _same(x, t, leg, epoch) && _owns(v, leg);
    bool valid() => installed == _leaseGrant && _stillUsable(v, leg) && owns();
    final Quality? q;
    try {
      if (!valid()) return false;
      final operation = port.nextOperation();
      if (!valid()) return false;
      q = await port.send<Quality>('reportMedia', {
        ...x.leg,
        'epoch': v.epoch,
        'rtt': rtt,
        'jitter': jitter,
        'loss': loss,
        'kbps': kbps,
      }, operation);
      if (!valid() || q == null ||
          !const {0, 180, 360, 720}.contains(q.height)) return false;
      port.limitHeight(q.height);
      if (!valid()) return false;
      stage.weak = q.weak;
      return true;
    } catch (_) {
      // The sample can be stale while the installation is still ours.
      if (!valid()) return false;
      rethrow;
    }
  }

  // @K1d K1e K1h H4c
  void lifecycle({required bool hidden, required bool locked}) {
    final life = ++_life, entryEpoch = session.epoch;
    final foreground = !hidden && !locked;
    ++_control;
    final leg = _leg, prior = _now, owner = _seatLife;
    bool sameOwner() => owner == _seatLife && prior?.call == _now?.call &&
        prior?.seat == _now?.seat;
    bool currentSeat() => life == _life && sameOwner();
    bool valid() => currentSeat() && leg == _leg &&
        (!foreground || session.epoch == entryEpoch);
    void settleCamera() {
      if (_lockCamera != owner || life != _life || !sameOwner()) return;
      _lockCamera = null;
      if (!_camera) port.camera(false);
    }
    void hideCamera() {
      if (!currentSeat()) return;
      _camera = false;
      _lockCamera = owner;
      try {
        _leavePip();
      } finally {
        settleCamera();
      }
    }
    try {
      if (foreground) {
        try {
          settleCamera();
        } finally {
          if (currentSeat()) _leavePip();
        }
        if (!valid()) return;
        final open = session.open;
        if (valid()) _covered = !open;
        return;
      }
      if (!locked && _lockCamera == owner) {
        try {
          settleCamera();
        } catch (_) {
          if (currentSeat()) _leavePip();
          rethrow;
        }
        if (!valid()) return;
      }
      _covered = true;
      if (locked) {
        _camera = false;
        _lockCamera = owner;
      }
      try {
        session.gate.interrupt(Signal.background);
      } catch (_) {
        if (!locked) hideCamera();
        rethrow;
      } finally {
        if (locked) {
          try {
            if (life == _life && sameOwner()) _leavePip();
          } finally {
            settleCamera();
          }
        }
      }
      if (!currentSeat()) return;
      if (!locked) {
        final lease = _lease, openingGrant = _leaseGrant, openingMode = _control;
        bool candidate() => valid() && openingGrant == _leaseGrant &&
            openingMode == _control && _covered && !_pipBusy && !reconnecting &&
            _switching == null && lease != null && _owns(lease, leg) &&
            lease.epoch >= _floor && _inTime(_leaseUntil) &&
            _now?.mode == 'video' && _now?.phase != 'ended';
        bool canOpen() => lease != null && candidate() &&
            _confirmed(lease, leg, candidate) && candidate();
        if (stage.pip && _pipSurface != null && canOpen() && stage.pip) return;
        if (_openingPip == null && canOpen() && _openingPip == null) {
          final attempt = Object(), command = _control;
          final installed = _leaseGrant, wasOpen = stage.pip;
          _openingPip = attempt;
          void finishClose(bool mayBeOpen) {
            if (!identical(_closeWhenIdle, attempt)) return;
            _closeWhenIdle = null;
            if (!mayBeOpen || !sameOwner() || _openingPip != null || stage.pip ||
                installed != _leaseGrant || _lease != null && !identical(lease, _lease)) return;
            // Only the original opening was cancelled. A revocation changes leg
            // but not seat; never call the adapter for a replacement call.
            _pipBusy = true;
            try {
              port.pictureInPicture(false);
            } finally {
              _pipBusy = false;
            }
          }
          try {
            _pipBusy = true;
            final bool enabled;
            try {
              enabled = port.pictureInPicture(true, lease: lease, onClosed: () {
                if (!sameOwner() || !identical(_openingPip, attempt) &&
                    !identical(_pipSurface, attempt)) return;
                if (identical(_openingPip, attempt)) _openingPip = null;
                _pipSurface = null;
                stage.pip = false;
                if (!_covered) return;
                final at = _life, command = ++_control;
                _camera = false;
                try {
                  port.camera(false);
                } finally {
                  if (_covered && at == _life && command == _control && sameOwner() &&
                      _openingPip == null && !stage.pip) unawaited(_screenOff());
                }
              });
            } catch (_) {
              finishClose(true);
              rethrow;
            } finally {
              _pipBusy = false;
            }
            if (!identical(_openingPip, attempt)) {
              finishClose(enabled || wasOpen);
              return;
            }
            final allowed = canOpen();
            if (!identical(_openingPip, attempt)) return;
            if (!allowed) {
              if (valid() && openingGrant == _leaseGrant && identical(lease, _lease)) {
                hideCamera();
              } else if (sameOwner() && identical(_openingPip, attempt)) {
                _leavePip();
              }
              return;
            }
            if (enabled && command == _control && _now?.mode == 'video') {
              _openingPip = null;
              _pipSurface = attempt;
              stage.pip = true;
              return;
            }
            if (!enabled) _openingPip = null;
          } catch (_) {
            if (!identical(_openingPip, attempt)) return;
            hideCamera();
            if (valid()) rethrow;
            return;
          }
        }
        if (valid()) hideCamera();
      }
      if (valid() && _now != null) unawaited(_screenOff());
    } catch (_) {
      if (valid()) rethrow;
    }
  }

  void _leavePip({bool reset = false}) {
    _pipSurface = null;
    final opening = _openingPip;
    final pending = opening != null;
    if (pending && _pipBusy) {
      _closeWhenIdle = opening;
      stage.pip = false;
    }
    _openingPip = null;
    final active = stage.pip;
    final wasBusy = _pipBusy;
    _pipBusy = true;
    try {
      if (reset) {
        stage.reset();
      } else {
        stage.leavePip();
      }
      if (pending && !active && !wasBusy) port.pictureInPicture(false);
    } finally {
      _pipBusy = wasBusy;
    }
  }
  Future<void> _screenOff() async {
    final x = _now;
    if (x == null) return;
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final command = _control, installed = _leaseGrant, source = _lease;
    var handedOff = false;
    var grant = _grants;
    bool valid() => _covered && !stage.pip && life == _life &&
        (handedOff || installed == _leaseGrant && identical(source, _lease)) &&
        command == _control && grant == _grants && _same(x, t, leg, epoch);
    try {
      if (!valid() || !await signal('screenLocked') || !valid() || reconnecting)
        return;
      handedOff = true;
      ++grant;
      await _renew(origin: valid);
    } catch (_) {
      _whenOwned(valid, () => port.camera(false));
    }
  }

  Future<bool> signal(String action) => _signal(action);

  bool _confirmed(Lease v, int leg, bool Function() current) {
    bool bound() => current() && _owns(v, leg) && v.epoch >= _floor &&
        _inTime(_leaseUntil) && _switching == null;
    if (!bound() || !_stillUsable(v, leg) || !bound()) return false;
    try {
      return port.connectedFor(v) && bound();
    } catch (_) {
      return false;
    }
  }

  Future<bool> _signal(String action, {int? heartbeat}) async {
    final x = _now;
    if (x == null || x.call.isEmpty || x.call.runes.length > 192 ||
        x.seat < 1 || x.revision < 1 ||
        !const {'connected', 'reconnect', 'lost', 'screenLocked'}.contains(action)) {
      return false;
    }
    // The media leg may survive a locked chat. A state read may not use
    // a replacement login to resolve an earlier signal.
    final readTurn = session.gate.bindReadTurn();
    final leg = _leg, life = _life, grant = _grants, lease = _lease;
    final recovery = _timeout, epoch = session.epoch, turn = _turn;
    final command = _control, installed = _leaseGrant;
    final attempt = _restoreAttempt, owner = _seatLife, cycle = _recoveryLife;
    bool owns() => _switching == null && owner == _seatLife && cycle == _recoveryLife &&
        _now?.room == x.room && _now?.group == x.group && leg == _leg && x.call == _now?.call && x.seat == _now?.seat &&
        life == _life && epoch == session.epoch && turn == _turn &&
        (action != 'connected' && action != 'reconnect' || identical(attempt, _restoreAttempt)) &&
        (heartbeat == null ? grant == _grants : heartbeat == _leaseGrant) &&
        installed == _leaseGrant && identical(lease, _lease) &&
      (action != 'screenLocked' || command == _control && life == _life &&
          epoch == session.epoch && turn == _turn && _covered && !stage.pip) &&
        identical(recovery, _timeout) && (!reconnecting || life == _life &&
            epoch == session.epoch && turn == _turn && _loss.elapsed < _budget);
    bool valid() => owns() && (action != 'connected' ||
        lease != null && _confirmed(lease, leg, owns)) && owns();
    if (!valid()) return false;
    final operation = port.nextOperation();
    if (operation.isEmpty || operation.runes.length > 192 || !valid() ||
        !identical(x, _now)) return false;
    final sent = x;
    // An ambiguous write gets one read, never another signal. Even an active
    // room cannot attest this operation, restore a lease or cancel the timer.
    Future<void> reconcile() async {
      try {
        bool sameSource() => owns() && readTurn();
      if (sameSource()) await _readState(sent, sameSource, sameSeat: true);
      } catch (_) {
        // State may be unavailable or the private chat may already be locked.
      }
    }
    final int? ack;
    try {
      ack = await port.send<int>('signalCall', Map<String, Object>.unmodifiable({
        ...sent.leg, 'action': action,
      }), operation);
    } catch (_) {
      await reconcile();
      if (!valid()) return false;
      rethrow;
    }
    if (!owns()) return false;
    if (ack == null || ack <= sent.revision) {
      await reconcile();
      return false;
    }
    if (!valid()) return false;
    final live = _now!;
    if (ack < live.revision || live.phase == 'ended') return false;
    if (ack > live.revision) {
      _now = CallState(live.call, live.room, live.mode, live.phase, ack,
          live.seat, live.group, requester: live.requester,
          participants: live.participants);
    }
    if (action == 'connected' && !_elapsed.isRunning) _elapsed.start();
    return true;
  }

  void reconnectCallFor(Duration limit) {
    if (_now == null || reconnecting) return;
    if (limit <= Duration.zero) {
      stopCall();
      return;
    }
    _budget = limit > const Duration(seconds: 30)
        ? const Duration(seconds: 30)
        : limit;
    _loss
      ..reset()
      ..start();
    final x = _now!;
    final owner = _seatLife, cycle = ++_recoveryLife;
    _timeout?.cancel();
    late final Timer timeout;
    bool valid() => cycle == _recoveryLife && identical(_timeout, timeout) && reconnecting &&
        _seatLife == owner && _now?.call == x.call && _now?.seat == x.seat;
    timeout = Timer(_budget, () {
      if (identical(_timeout, timeout) && reconnecting && _now?.call == x.call) stopCall();
    });
    _timeout = timeout;
    try {
      try {
        _dropMedia();
      } finally {
        try {
          if (valid()) _leavePip();
        } finally {
          try {
            if (valid()) port.suspend();
          } finally {
            final left = _budget - _loss.elapsed;
            if (valid() && left > Duration.zero) {
              port.retryWithin(left, call: x.call, seat: x.seat, onPathReady: () async {
                // An old retry cannot revive a replaced seat, restart a deadline,
                // race another restore, or turn general connectivity into RT proof.
                if (!valid() || _switching != null || _restoreAttempt != null ||
                    _loss.elapsed >= _budget) return false;
                try {
                  final ok = await restored();
                  return ok && cycle == _recoveryLife && owner == _seatLife &&
                      !reconnecting && _now?.call == x.call && _now?.seat == x.seat;
                } catch (_) {
                  return false;
                }
              });
            }
          }
        }
      }
    } catch (_) {
      if (valid()) rethrow;
    }
  }

  Future<bool> restored() async {
    final x = _now;
    if (x == null || _restoreAttempt != null || !reconnecting || _loss.elapsed >= _budget)
      return false;
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final timeout = _timeout;
    var grant = _grants;
    final attempt = Object();
    bool valid() => identical(attempt, _restoreAttempt) &&
        identical(_timeout, timeout) && reconnecting &&
        _loss.elapsed < _budget && life == _life && grant == _grants &&
        _same(x, t, leg, epoch);
    final initialGrant = _leaseGrant, initialLease = _lease;
    bool ownsInitial() => initialGrant == _leaseGrant && identical(initialLease, _lease);
    var issued = false;
    _restoreAttempt = attempt;
    try {
      if (!await signal('reconnect') || !valid() || !ownsInitial()) return false;
      issued = true;
      ++grant;
      if (!await renew(duringRecovery: true) || !valid()) return false;
      final v = _lease;
      if (v == null || !_owns(v, leg)) return false;
      bool live() => valid() && _owns(v, leg) && _inTime(_leaseUntil);
      if (!_confirmed(v, leg, live)) {
        final left = _earlier(_budget - _loss.elapsed, _leaseUntil - _mediaClock.elapsed);
        if (left <= Duration.zero || !live()) return false;
        await port.waitForLink(v, left).timeout(left);
      }
      if (!live() || !_confirmed(v, leg, live) || !live()) return false;
      if (!await signal('connected') || !valid() ||
          !_confirmed(v, leg, valid) || !valid() || !_owns(v, leg)) return false;
      _loss.stop();
      timeout?.cancel();
      _timeout = null;
      return true;
    } catch (_) {
      if (!valid() || !issued && !ownsInitial()) return false;
      rethrow;
    } finally {
      if (identical(_restoreAttempt, attempt)) _restoreAttempt = null;
    }
  }

  // @K1g K1h K1b K2b H4c
  Future<bool> end() async {
    final x = _now;
    if (x == null) return false;
    final owner = _seatLife, life = _life, epoch = session.epoch;
    final turn = _turn, leg = _leg, cycle = _recoveryLife, deadline = _timeout;
    final int? ack;
    bool valid() => owner == _seatLife && cycle == _recoveryLife &&
        identical(deadline, _timeout) && x.call == _now?.call && x.seat == _now?.seat;
    bool clean() => valid() && _cleanBinding(
        life == _life && _same(x, turn, leg, epoch), epoch);
    try {
      final operation = port.nextOperation();
      if (!valid()) return false;
      ack = await port.send<int>(x.group ? 'leaveCallRoom' : 'endCall', {
        ...x.ref,
        'seat': x.seat,
      }, operation);
    } catch (_) {
      if (!clean()) return false;
      rethrow;
    }
    return clean() && ack != null;
  }

  bool _bindNew(CallState state, int epoch) {
    final seat = ++_seatLife, leg = _leg, recovery = _timeout;
    final turn = _turn, life = _life;
    _now = state;
    _covered = false;
    bool retained() => seat == _seatLife && leg == _leg &&
        identical(recovery, _timeout) && _now?.call == state.call &&
        _now?.seat == state.seat;
    try {
      port.bind(state.call, state.seat);
    } catch (_) {
      // stopCall also cancels a recovery deadline. Do not clean a new leg.
      if (!retained()) return false;
      final report = epoch == session.epoch && turn == _turn && life == _life;
      if (!_cleanBinding(report, epoch)) return false;
      rethrow;
    }
    return retained();
  }

  bool _cleanBinding(bool report, int epoch) {
    final owner = _seatLife, life = _life, turn = _turn, leg = _leg;
    bool canReport() {
      try {
        return report && _readableFor(() => epoch == session.epoch && _now == null &&
            _seatLife == owner + 1 && _life == life + 1 && _turn == turn + 1 &&
            _leg == leg + 1);
      } catch (_) {
        return false;
      }
    }
    try {
      stopCall();
    } catch (_) {
      if (!canReport()) return false;
      rethrow;
    }
    return canReport();
  }

  void stopCall() {
    ++_turn;
    ++_seatLife;
    _lockCamera = null;
    _switching = null;
    _duringSwitch = 0;
    final leg = _leg + 1;
    ++_life;
    _floor = 0;
    _restoreAttempt = null;
    _timeout?.cancel();
    _timeout = null;
    _loss
      ..stop()
      ..reset();
    _elapsed
      ..stop()
      ..reset();
    _now = null;
    bool valid() => leg == _leg && _now == null;
    final seat = _seatLife, life = _life, epoch = session.epoch, turn = _turn;
    try {
      try {
        try {
          _dropMedia();
        } finally {
          if (valid()) _leavePip(reset: true);
        }
      } finally {
        if (valid()) port.stop();
      }
    } catch (_) {
      if (!valid() || seat != _seatLife || life != _life || turn != _turn ||
          epoch != session.epoch) return;
      rethrow;
    }
  }

  void revoke() {
    try {
      stopCall();
    } finally {
      for (final id in _waiting.keys.toList()) {
        silence(id);
      }
      log.clear();
    }
  }

  void dispose() {
    session.detach(_wipe);
    log.dispose();
    revoke();
  }

  // @K1h K1g K1b K2b
  Future<bool> refresh(String call) async {
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final x = _now;
    if (x == null || call != x.call || call.isEmpty || call.runes.length > 192) return false;
    return _readState(x, () => life == _life && _same(x, t, leg, epoch),
        sameSeat: false);
  }

  Future<bool> _readState(CallState sent, bool Function() owns,
      {required bool sameSeat}) async {
    final readTurn = session.gate.bindReadTurn();
    bool valid() => readTurn() && _switching == null && _readableFor(owns) &&
        readTurn() && _switching == null;
    if (!valid()) return false;
    final CallState? v;
    try {
      v = await session.withSession<CallState>((stamp) {
        if (!stamp.valid || !readTurn() || !owns() || _switching != null) {
          throw StateError('stale call');
        }
        return session.transport.request<CallState>(stamp, 'getCall',
            Map<String, Object>.unmodifiable({'call': sent.call}), null);
      });
    } catch (_) {
      if (!valid()) return false;
      rethrow;
    }
    if (v == null || !valid() || v.call != sent.call || v.room != sent.room ||
        v.group != sent.group || v.revision < 1 || v.revision < sent.revision ||
        v.revision < _now!.revision ||
        !const {'audio', 'video'}.contains(v.mode) ||
        !const {'ringing', 'connecting', 'active', 'reconnecting', 'ended'}.contains(v.phase)) {
      return false;
    }
    if (sameSeat && (v.seat != sent.seat || v.seat < 1 ||
        v.revision <= sent.revision)) return false;
    return acceptState(v);
  }

  // @K1f K1a K2a
  Future<bool> again(String id, {List<String> invite = const []}) async {
    final item = log.details(id);
    if (item == null) return false;
    return item.group
        ? enter('openCallRoom', {
            'room': item.room,
            'mode': item.mode,
            'invite': List<String>.unmodifiable(invite),
          })
        : start(item.room, item.mode);
  }

  // @K2d K1g H4c
  Future<bool> expand(String room, List<String> selected) async {
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final x = _now, priorSeat = _seatLife;
    if (_switching != null || x == null || x.group) return false;
    bool currentSeat() => _switching == null && priorSeat == _seatLife &&
        life == _life && _same(x, t, leg, epoch);
    bool valid() => _readableFor(currentSeat);
    if (!valid()) return false;
    final List<String> invite;
    try {
      invite = List<String>.unmodifiable(selected);
    } catch (_) {
      if (!currentSeat() || !valid()) return false;
      rethrow;
    }
    if (invite.isEmpty || !valid()) return false;
    final CallState? v;
    try {
      final operation = port.nextOperation();
      if (!valid()) return false;
      v = await session.submit<CallState>('expandCall', {
        ...x.ref,
        'room': room,
        'invite': invite,
      }, id: operation);
    } catch (_) {
      if (!(valid())) return false;
      rethrow;
    }
    if (v == null || !valid() || !v.group || v.call == x.call ||
        v.room != room || v.seat <= 0 || v.phase == 'ended') return false;
    if (!_cleanBinding(true, epoch)) return false;
    bool owner() => _readableFor(() => epoch == session.epoch &&
        _turn == t + 1 && _leg == leg + 1 && _life == life + 1);
    if (!owner() || _now != null) return false;
    final binding = _seatLife + 1;
    if (!_bindNew(v, epoch)) return false;
    final CallState expandedCall = v;
    int? preparing;
    bool active() => _readableFor(() => (preparing == null || preparing == _grants) &&
        binding == _seatLife && _life == life + 1 && _same(expandedCall, t + 1, leg + 1, epoch));
    if (!active()) return false;
    preparing = _grants + (_lease == null ? 1 : 0);
    try {
      await prepare(v.call);
    } catch (_) {
      if (!active()) return false;
      rethrow;
    }
    return active();
  }

  // @K1h K1d K2b H4c
  void stopIf(String call) {
    if (_now?.call == call) stopCall();
  }

  void pruneRings() {
    for (final id in _waiting.keys.toList()) {
      if (prompt(id) == null) silence(id);
    }
  }

  void recheckMedia(String call, int revision) {
    final x = _now;
    if (x == null || x.call != call) return;
    if (_switching != null) {
      if (revision > _duringSwitch) _duringSwitch = revision;
      return;
    }
    if ((_lease?.epoch ?? 0) >= revision || revision <= _floor) return;
    _floor = revision;
    final leg = ++_leg;
    final grant = ++_grants;
    ++_control;
    _pendingGrant = null;
    _dueBeat = null;
    _renewal?.cancel();
    _expiry?.cancel();
    final v = _lease;
    _lease = null;
    bool valid() => _leg == leg && _now?.call == x.call &&
        _now?.seat == x.seat && _lease == null;
    final seat = _seatLife, life = _life, epoch = session.epoch, turn = _turn;
    bool ownsRequest() => valid() && grant == _grants && seat == _seatLife &&
        life == _life && turn == _turn && epoch == session.epoch;
    try {
      try {
        _leavePip();
      } finally {
        try {
          if (valid()) port.camera(false);
        } finally {
          try {
            if (valid()) port.audio(false);
          } finally {
            try {
              if (v != null && !identical(v, _lease)) port.release(v);
            } finally {
              if (ownsRequest()) port.suspend();
            }
          }
        }
      }
    } catch (_) {
      if (!ownsRequest()) return;
      rethrow;
    }
    if (ownsRequest() && !reconnecting) unawaited(_recheck(call));
  }

  Future<void> _recheck(String call) async {
    final x = _now;
    if (x == null || x.call != call || reconnecting) return;
    final t = _turn, leg = _leg, epoch = session.epoch, life = _life;
    final grant = _grants + 1;
    try {
      await renew();
    } catch (_) {
      _whenOwned(() => grant == _grants && life == _life && _same(x, t, leg, epoch) &&
          _lease == null && !reconnecting, () => port.suspend());
    }
  }

  // UI timeout cleanup is local to this binding. Authenticated notices still
  // use stopIf(call); an old timeout is not such a notice.
  void Function()? endCleanupFor(CallState expected) {
    if (!identical(_now, expected) || _switching != null) return null;
    final owner = _seatLife, cycle = _recoveryLife, deadline = _timeout;
    final call = expected.call, seat = expected.seat;
    return () {
      if (_switching != null || owner != _seatLife || cycle != _recoveryLife ||
          !identical(deadline, _timeout) || call != _now?.call || seat != _now?.seat) {
        return;
      }
      stopCall();
    };
  }
}
