import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/widgets.dart' show Widget;

import '../access/controller.dart';
import '../devices/controller.dart' show Action;
import '../devices/wire.dart' show encodeDeviceAction;
import '../runtime.dart' show SessionProof;
import 'controller.dart';
import 'device_authority.dart';
import 'entry_device.dart';
import 'live_entry.dart';

typedef DeviceSnapshot = ({
  Object installation,
  PinGrant pinGrant,
  String platform,
  String build,
  String locale,
  bool online,
  bool hasDevice,
  bool lease,
  bool pending,
  bool type,
  bool ring,
  bool read,
  int revision,
  Gate gate,
  Stamp? owner,
  String? flow,
  Bootstrap policy,
});

enum DeviceCut { cover, reads, content, input, call, terminal }

/// The guard is captured *before* resolving the step. The registered step is
/// the enrollment flow. Snapshot.flow, when set, is the active PIN flow.
/// No platform callbacks run in held() or matches().
final class RegistrationClaim {
  RegistrationClaim._(this.before, this.step, this._held);

  final DeviceSnapshot before;
  final Step step;
  final bool Function() _held;

  // A local operation discriminator for the authenticated one-use enrollment.
  // This is never a network operation ID or a substitute for its receipt.
  String get operation => 'firstSession/${step.purpose.name}/${step.flow}';

  bool get held => _held() && before.pinGrant.live;

  static bool _mayType(DeviceSnapshot s) =>
      !s.pending &&
      !s.policy.stopAll &&
      !s.policy.requiredUpgrade &&
      s.type &&
      !s.read &&
      s.owner == null &&
      s.gate == Gate.pin &&
      (s.online || s.lease) &&
      (s.flow == null || !s.policy.stopLogin);

  static bool eligible(DeviceSnapshot s, String flow) =>
      flow.trim().isNotEmpty &&
      const {'IP', 'AN', 'TA', 'PA'}.contains(s.platform) &&
      (s.flow == null || s.flow == flow) &&
      s.revision > 0 &&
      s.revision <= 9007199254740991 &&
      s.online &&
      _mayType(s) &&
      !s.policy.stopRegistration &&
      s.pinGrant.live;

  bool matches(DeviceSnapshot s, Step? actual) =>
      actual != null &&
      actual.next == Stage.registered &&
      actual.next == step.next &&
      actual.flow == step.flow &&
      actual.purpose == step.purpose &&
      (step.purpose == Purpose.signup || step.purpose == Purpose.newOwner) &&
      identical(before.installation, s.installation) &&
      identical(before.pinGrant, s.pinGrant) &&
      s.revision == before.revision &&
      s.platform == before.platform &&
      s.locale == before.locale &&
      s.build == before.build &&
      s.flow == before.flow &&
      s.lease == before.lease &&
      s.hasDevice == before.hasDevice &&
      eligible(s, step.flow) &&
      held;

  bool completed(DeviceSnapshot s, Stamp stamp) =>
      identical(before.installation, s.installation) &&
      s.revision == before.revision &&
      s.platform == before.platform &&
      s.locale == before.locale &&
      s.build == before.build &&
      s.flow == null &&
      s.hasDevice &&
      s.online &&
      s.read &&
      s.lease &&
      s.gate == Gate.opened &&
      !s.pending &&
      !s.policy.stopRegistration &&
      !s.policy.stopAll &&
      !s.policy.requiredUpgrade &&
      identical(s.owner, stamp) &&
      stamp.valid &&
      s.pinGrant.follows(before.pinGrant, operation) &&
      _held();
}

/// Snapshot and every operation independently authenticate the ticket and
/// installation. Owner is the canonical Stamp object of this read epoch.
/// Neither offline nor pair may retain or copy borrowed input bytes. The
/// provider owns the protected restart fence, one-shot claims, immutable
/// device commands, commit-time policy checks and physical invalidation.
typedef DevicePrimitives = ({
  DeviceSnapshot Function(Object) snapshot,
  Step? Function(Object, String) step,
  void Function(Object, Step) discardQr,
  String Function(Object, Stage, List<String>) sealInput,
  String Function(Object, Uint8List, Uint8List) pair,
  void Function(Object, Step) activateLogin,
  Widget? Function(Object) renderLogin,
  String? Function(Object) maskedNumber,
  // Atomically authenticate this exact unexpired grant and revision before
  // classifying. A classification never extends the lease or grants access.
  Reply Function(Object, Uint8List, int, PinGrant) offline,
  Duration Function(Object, int, int) deadline,
  Stamp? Function(Object) consumeStamp,
  String? Function(Object) consumeRestart,
  // Under the protected lock recheck claim.matches, authenticate and spend
  // the original enrollment receipt, and install its exact grant successor.
  // Null certifies that no spend occurred. Any uncertain outcome must throw.
  Future<Stamp?> Function(Object, RegistrationClaim) registration,
  Future<void> Function(Object, String) preserve,
  Future<Stamp?> Function(Object) reconcile,
  String Function(Object, Stamp, String, int, Action, String?) reserveAction,
  SessionProof? Function(Object, Stamp, String, Uri, String?, String?)
  signAction,
  void Function() Function(Object, Stamp, void Function()) observe,
  void Function(Object, DeviceCut) cut,
  void Function(Object, Duration) reconnect,
});

final class LiveDevice implements DeviceAuthority {
  LiveDevice(
    this.ticket,
    this.platformCode,
    this._origin,
    this._current,
    EntryPrimitives entry,
    this._native,
  ) {
    if (!const {
          'IP',
          'AN',
          'PA',
          'TA',
          'MC',
          'WN',
          'WB',
        }.contains(platformCode) ||
        _origin.scheme != 'https' ||
        _origin.host.isEmpty ||
        _origin.port != 443 ||
        _origin.authority.contains('@') ||
        _origin.hasQuery ||
        _origin.hasFragment ||
        (_origin.toString() != _origin.origin &&
            _origin.toString() != '${_origin.origin}/') ||
        !_current())
      _deny();
    final baseline = _native.snapshot(ticket);
    if (!baseline.pinGrant.live ||
        baseline.platform != platformCode ||
        baseline.revision < 0 ||
        baseline.revision > 9007199254740991)
      _deny();
    _floor = baseline.revision;
    _installation = baseline.installation;
    buildVersion = baseline.build;
    localeCode = baseline.locale;
    _entry = LiveEntry(ticket, _origin, entryCurrent, entry);
    if (buildVersion.trim().isEmpty ||
        localeCode.trim().isEmpty ||
        !entryCurrent())
      _deny();
  }

  final Object ticket;
  final Uri _origin;
  final bool Function() _current;
  final DevicePrimitives _native;
  late final LiveEntry _entry;
  late final Object _installation;
  @override
  final String platformCode;
  @override
  late final String buildVersion, localeCode;

  bool _closed = false, _checking = false, _claiming = false;
  int _floor = 0, _reads = 0, _inputs = 0;
  final _watchers = <void Function()>{};
  final _registrations = <String>{};
  bool _registering = false;
  bool _signing = false;
  final _actionKeys = <String>{};
  ({Stamp stamp, String target, String body, String key})? _action;

  Never _deny() => throw const FormatException();

  DeviceSnapshot _state() {
    if (_closed || _checking) _deny();
    _checking = true;
    try {
      if (!_current() || _closed) _deny();
      final s = _native.snapshot(ticket);
      if (!identical(s.installation, _installation) ||
          s.build != buildVersion ||
          s.locale != localeCode ||
          s.platform != platformCode ||
          s.revision < _floor ||
          s.revision > 9007199254740991 ||
          s.flow == '' ||
          !_current() ||
          _closed ||
          !s.pinGrant.live)
        _deny();
      _floor = s.revision;
      return s;
    } finally {
      _checking = false;
    }
  }

  @override
  bool entryCurrent() {
    try {
      _state();
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  bool get online => _state().online;
  @override
  bool get currentLease => _state().lease;
  @override
  bool get hasDevice => _state().hasDevice;
  @override
  bool get restartPending => _state().pending;
  @override
  String? get currentFlow => _state().flow;
  @override
  int get controlRevision => _state().revision;

  @override
  PinState pinState() {
    final s = _state();
    if (!s.pinGrant.live) _deny();
    final allowed =
        !s.pending && !s.policy.stopAll && !s.policy.requiredUpgrade;
    return (
      grant: s.pinGrant,
      online: s.online,
      lease: s.lease,
      typing: RegistrationClaim._mayType(s),
      read:
          allowed &&
          s.hasDevice &&
          s.owner?.valid == true &&
          s.read &&
          s.online &&
          s.lease &&
          s.gate == Gate.opened,
      pending: s.pending,
      revision: s.revision,
      gate: s.gate,
      owner: s.owner,
      flow: s.flow,
    );
  }

  @override
  Future<Bootstrap> localPolicy() async => _state().policy;

  @override
  Step? resolveEntryStep(String flow) {
    final turn = _inputs;
    if (flow.isEmpty) return null;
    final before = _state();
    if (turn != _inputs) return null;
    final step = _native.step(ticket, flow);
    final after = _state();
    return step?.flow == flow &&
            turn == _inputs &&
            identical(before.pinGrant, after.pinGrant) &&
            before.revision == after.revision
        ? step
        : null;
  }

  @override
  void discardPendingQR(Step step) {
    if (step.purpose != Purpose.link ||
        step.next != Stage.qr ||
        step.flow.isEmpty)
      _deny();
    _native.discardQr(ticket, step);
  }

  @override
  EntryLease reserveEntry(
    String op,
    Purpose purpose, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  }) {
    final turn = _inputs;
    final s = _state();
    final registration =
        purpose == Purpose.signup || purpose == Purpose.newOwner;
    if (!s.online ||
        op != 'cancelAuth' &&
            (s.pending ||
                s.policy.stopAll ||
                s.policy.requiredUpgrade ||
                registration && s.policy.stopRegistration ||
                (purpose == Purpose.login || purpose == Purpose.link) &&
                    s.policy.stopLogin) ||
        actor != null && !mayRead(actor) ||
        op == 'approveQR' && !const {'IP', 'AN'}.contains(platformCode) ||
        (op == 'claimQR' || op == 'createQR') &&
            !const {'MC', 'WN', 'WB'}.contains(platformCode))
      _deny();
    if (step != null) {
      final actual = resolveEntryStep(step.flow);
      if (actual == null ||
          actual.next != step.next ||
          actual.purpose != purpose ||
          step.purpose != purpose)
        _deny();
    }
    if (!s.pinGrant.live || turn != _inputs || _registering) _deny();
    return _entry.reserveEntry(
      op,
      purpose,
      step: step,
      ref: ref,
      actor: actor,
      challenge: challenge,
      binding: binding,
      accept: accept,
    );
  }

  @override
  bool mayRead(Stamp stamp) {
    final turn = _reads;
    final s = _state();
    return turn == _reads &&
        stamp.valid &&
        identical(stamp, s.owner) &&
        s.hasDevice &&
        s.online &&
        s.lease &&
        s.read &&
        !s.pending &&
        !s.policy.stopAll &&
        !s.policy.requiredUpgrade &&
        s.gate == Gate.opened;
  }

  @override
  bool mayType({required bool offline}) {
    final s = pinState();
    return s.typing && s.online != offline && s.grant.live;
  }

  @override
  bool mayRing() {
    final s = _state();
    return s.online &&
        s.ring &&
        !s.pending &&
        !s.policy.stopAll &&
        !s.policy.requiredUpgrade &&
        const {Gate.pin, Gate.opened, Gate.sealed}.contains(s.gate);
  }

  @override
  bool currentControl(int revision, Gate next) {
    final s = _state();
    return s.online &&
        s.revision == revision &&
        s.gate == next &&
        const {Gate.revoked, Gate.remote, Gate.timed, Gate.pin}.contains(next);
  }

  @override
  EntryLease takeOnlineProof(Uint8List digits, int revision, String? flow) {
    final turn = _inputs;
    final s = pinState();
    if (s.revision != revision ||
        revision <= 0 ||
        s.flow != flow ||
        !s.online ||
        !s.typing ||
        !s.grant.live ||
        turn != _inputs ||
        _registering)
      _deny();
    return _entry.takeOnlineProof(digits, revision, flow);
  }

  @override
  EntryLease takeRefresh() {
    final turn = _inputs;
    final s = _state();
    if (!s.online ||
        s.pending ||
        s.policy.stopAll ||
        s.policy.requiredUpgrade ||
        turn != _inputs ||
        _registering)
      _deny();
    return _entry.takeRefresh();
  }

  @override
  Reply localCheck(Uint8List digits, PinGrant expected) {
    final turn = _inputs, reads = _reads;
    if (digits.length != 6 || digits.any((v) => v > 9)) _deny();
    final s = pinState();
    bool held() =>
        !_closed && turn == _inputs && reads == _reads && expected.live;
    if (!identical(s.grant, expected) ||
        s.online ||
        !s.lease ||
        s.gate != Gate.pin ||
        !s.typing ||
        _registering ||
        !held())
      _deny();
    final reply = _native.offline(ticket, digits, s.revision, expected);
    if (!held() ||
        pinState() != s ||
        !held() ||
        reply.stamp != null ||
        reply.answer == Answer.open ||
        (reply.answer == Answer.startOver) != (reply.restartRef != null) ||
        reply.restartRef?.trim() == '' ||
        (reply.answer == Answer.timed) != (reply.remaining != null) ||
        reply.remaining != null && reply.remaining! <= Duration.zero)
      _deny();
    return reply;
  }

  @override
  Duration remaining(int serverTime, int until) {
    if (until <= serverTime || !entryCurrent()) _deny();
    final value = _native.deadline(ticket, serverTime, until);
    if (value <= Duration.zero || !entryCurrent()) _deny();
    return value;
  }

  @override
  Stamp? issuedStamp() {
    final turn = _reads;
    if (!online) return null;
    final stamp = _native.consumeStamp(ticket);
    return stamp != null && mayRead(stamp) && turn == _reads ? stamp : null;
  }

  @override
  String? sealedReference() {
    if (!entryCurrent()) return null;
    final ref = _native.consumeRestart(ticket);
    return ref != null && ref.trim().isNotEmpty && entryCurrent() ? ref : null;
  }

  @override
  Future<Stamp?> takeRegistration(String flow) async {
    if (flow.trim().isEmpty ||
        _registering ||
        _registrations.contains(flow) ||
        _closed)
      return null;
    _registering = true;
    final reads = _reads, inputs = _inputs;
    var active = true;
    bool held() => active && !_closed && reads == _reads && inputs == _inputs;
    try {
      final before = _state();
      if (!held() || !RegistrationClaim.eligible(before, flow)) return null;
      final step = _native.step(ticket, flow);
      if (!held() || !before.pinGrant.live || step == null || step.flow != flow)
        return null;
      final claim = RegistrationClaim._(before, step, held);
      if (!claim.matches(before, step) || !claim.matches(_state(), step))
        return null;
      // Mark before entering the protected transition, including synchronous
      // reentry. Only an explicit non-issuance allows a later attempt.
      if (!_registrations.add(flow)) return null;
      final stamp = await _native.registration(ticket, claim);
      if (stamp == null) {
        _registrations.remove(flow);
        return null;
      }
      if (!held() || before.pinGrant.live || !stamp.valid) return null;
      final after = _state();
      return claim.completed(after, stamp) ? stamp : null;
    } finally {
      active = false;
      _registering = false;
    }
  }

  @override
  String reserveDeviceAction(
    Stamp stamp,
    String target,
    int expected,
    Action action,
    String? name,
  ) {
    if (_claiming || _signing || _action != null) _deny();
    _claiming = true;
    final turn = _reads;
    try {
      encodeDeviceAction('local', target, expected, action, name);
      if (!mayRead(stamp) || turn != _reads) _deny();
      final key = _native.reserveAction(
        ticket,
        stamp,
        target,
        expected,
        action,
        name,
      );
      if (!_actionKeys.add(key)) _deny();
      final body = jsonEncode(
        encodeDeviceAction(key, target, expected, action, name),
      );
      if (!mayRead(stamp) || turn != _reads) _deny();
      _action = (stamp: stamp, target: target, body: body, key: key);
      return key;
    } finally {
      _claiming = false;
    }
  }

  @override
  SessionProof? signDevice(
    Stamp stamp,
    String method,
    Uri url,
    String? body,
    String? key,
  ) {
    final turn = _reads;
    if (_signing || _claiming) return null;
    _signing = true;
    try {
      bool valid() => turn == _reads && mayRead(stamp) && turn == _reads;
      if (!valid()) return null;
      final pending = _action;
      final Uri expected;
      if (method == 'GET') {
        if (body != null || key != null) return null;
        expected = _origin.replace(path: '/v1/devices');
      } else {
        _action = null;
        if (pending == null ||
            method != 'POST' ||
            !identical(pending.stamp, stamp) ||
            pending.key != key ||
            pending.body != body)
          return null;
        expected = _origin.replace(
          path: '/v1/devices/${pending.target}/actions',
        );
      }
      if (url.toString() != expected.toString() || !valid()) return null;
      final proof = _native.signAction(
        ticket,
        stamp,
        method,
        expected,
        body,
        key,
      );
      if (proof == null ||
          !identical(proof.stamp, stamp) ||
          proof.origin.toString() != _origin.toString())
        return null;
      var checking = false, lost = false;
      bool current() {
        if (lost || checking) {
          lost = true;
          return false;
        }
        checking = true;
        try {
          if (!valid() || lost || !proof.current() || lost || !valid())
            lost = true;
          return !lost;
        } catch (_) {
          lost = true;
          return false;
        } finally {
          checking = false;
        }
      }

      bool header(String s) =>
          s.isNotEmpty &&
          s.length <= 8192 &&
          s.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);
      if (!header(proof.bearer) || !header(proof.proof) || !current())
        return null;
      return (
        stamp: stamp,
        origin: _origin,
        bearer: proof.bearer,
        proof: proof.proof,
        current: current,
      );
    } finally {
      _signing = false;
    }
  }

  @override
  void Function() watchDevice(Stamp stamp, void Function() revoked) {
    final turn = _reads;
    void Function()? remove;
    var done = false;
    void stop() {
      if (done) return;
      done = true;
      _watchers.remove(stop);
      try {
        revoked();
      } finally {
        remove?.call();
      }
    }

    _watchers.add(stop);
    try {
      if (!mayRead(stamp) || turn != _reads) _deny();
      remove = _native.observe(ticket, stamp, stop);
      if (done) {
        remove();
      } else if (!mayRead(stamp) || turn != _reads) {
        stop();
      }
      return () {
        _watchers.remove(stop);
        if (done) return;
        done = true;
        remove?.call();
      };
    } catch (_) {
      _watchers.remove(stop);
      stop();
      _deny();
    }
  }

  @override
  Future<void> preserveRestart(String ref) async {
    if (ref.trim().isEmpty || !entryCurrent()) _deny();
    await _native.preserve(ticket, ref);
    if (!restartPending) _deny();
  }

  @override
  Future<Stamp?> reconcileRestart() async {
    if (!restartPending || !online) return null;
    final turn = _reads;
    final stamp = await _native.reconcile(ticket);
    return stamp != null && !restartPending && mayRead(stamp) && turn == _reads
        ? stamp
        : null;
  }

  @override
  String? get boundNumber {
    final s = _state();
    if (s.gate != Gate.timed && s.gate != Gate.remote) return null;
    final value = _native.maskedNumber(ticket);
    final after = _state();
    return after.gate == s.gate &&
            after.revision == s.revision &&
            identical(after.pinGrant, s.pinGrant)
        ? value
        : null;
  }

  @override
  Future<String> bind(Stage step, List<String> fields) {
    final turn = _inputs;
    final before = _state();
    if (!before.online ||
        before.pending ||
        before.policy.stopAll ||
        before.policy.requiredUpgrade ||
        _registering ||
        fields.length > 2 ||
        !const {
          Stage.number,
          Stage.sms,
          Stage.email,
          Stage.profile,
          Stage.qr,
          Stage.approval,
          Stage.edit,
        }.contains(step))
      _deny();
    final input = List<String>.unmodifiable(fields);
    if (input.length > 2 || turn != _inputs || !before.pinGrant.live || _closed)
      _deny();
    final ref = _native.sealInput(ticket, step, input);
    if (ref.trim().isEmpty ||
        input.contains(ref) ||
        !entryCurrent() ||
        !before.pinGrant.live ||
        turn != _inputs)
      _deny();
    return Future.value(ref);
  }

  @override
  Future<void> bindLogin(Step step) {
    final turn = _inputs;
    final actual = resolveEntryStep(step.flow);
    if (step.next != Stage.pin ||
        actual?.next != Stage.pin ||
        actual?.purpose != step.purpose ||
        !const {Purpose.login, Purpose.link}.contains(step.purpose))
      _deny();
    _native.activateLogin(ticket, step);
    if (!entryCurrent() || turn != _inputs || currentFlow != step.flow) _deny();
    return Future.value();
  }

  @override
  Future<String> storePair(Uint8List first, Uint8List second) {
    final turn = _inputs;
    final before = _state();
    if (!before.online ||
        before.pending ||
        before.policy.stopAll ||
        before.policy.requiredUpgrade ||
        before.policy.stopRegistration ||
        _registering ||
        !const {'IP', 'PA', 'AN', 'TA'}.contains(platformCode) ||
        first.length != 6 ||
        second.length != 6)
      _deny();
    var differs = false;
    for (var i = 0; i < 6; i++) {
      if (first[i] > 9 || second[i] > 9) _deny();
      if (first[i] != second[i]) differs = true;
    }
    if (!differs || !before.pinGrant.live || turn != _inputs || _closed)
      _deny();
    final ref = _native.pair(ticket, first, second);
    if (ref.trim().isEmpty ||
        !entryCurrent() ||
        !before.pinGrant.live ||
        turn != _inputs)
      _deny();
    return Future.value(ref);
  }

  @override
  Widget? loginQr() {
    final turn = _inputs;
    if (!const {'MC', 'WN', 'WB'}.contains(platformCode) || !entryCurrent())
      return null;
    final s = _state();
    if (!s.online ||
        s.pending ||
        s.policy.stopAll ||
        s.policy.stopLogin ||
        s.policy.requiredUpgrade ||
        turn != _inputs)
      return null;
    final qr = _native.renderLogin(ticket);
    return entryCurrent() && s.pinGrant.live && turn == _inputs ? qr : null;
  }

  @override
  void cover() {
    ++_reads;
    _action = null;
    _native.cut(ticket, DeviceCut.cover);
  }

  @override
  void discardContent() => _native.cut(ticket, DeviceCut.content);
  @override
  void stopCall() => _native.cut(ticket, DeviceCut.call);
  @override
  void reconnectCallFor(Duration limit) {
    if (!entryCurrent() ||
        limit <= Duration.zero ||
        limit > const Duration(seconds: 30))
      _deny();
    _native.reconnect(ticket, limit);
  }

  @override
  void invalidateReads() {
    ++_reads;
    _action = null;
    final watchers = _watchers.toList(growable: false);
    _watchers.clear();
    try {
      _native.cut(ticket, DeviceCut.reads);
    } finally {
      for (final stop in watchers) {
        try {
          stop();
        } catch (_) {}
      }
    }
  }

  @override
  void invalidateInput() {
    ++_inputs;
    try {
      _entry.invalidate();
    } finally {
      _native.cut(ticket, DeviceCut.input);
    }
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    try {
      invalidateReads();
    } finally {
      try {
        invalidateInput();
      } finally {
        _native.cut(ticket, DeviceCut.terminal);
      }
    }
  }
}
