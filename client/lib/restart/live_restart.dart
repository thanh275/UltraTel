import '../access/controller.dart' show Stamp;
import '../identity/entry_device.dart';
import '../identity/sealed_entry_vault.dart';
import '../installed.dart' show ControlEvent;
import '../restart_host.dart' show RestartSnapshot;
import '../restart_reconnect.dart';
import '../restart_store.dart';
import 'controller.dart';
import 'live_channel.dart';
import 'live_receipts.dart';

typedef RestartRecord = ({RestartSnapshot state, Pending? pin, bool locked});

enum RestartWrite { seal, pin, spend, stop, recover, install, acknowledge }

typedef RestartChange = ({
  RestartWrite action,
  R2VaultImage expected,
  String? verifier,
  Object? evidence,
  Stamp? accepted,
});
typedef RestartWritten = ({Object revision, Object? permit, Stamp? installed});

/// read returns the independent durable pin, not a copy of head. write is
/// an installation-scoped transaction against every field of expected,
/// with a fresh revision and a final rights/lock/lifetime check at commit.
/// seal consumes the one-use verifier, encrypts the command and changes local
/// roles with contacts and erase disabled. install and recover require verified
/// new keys and an empty account. Only recover may settle without a read grant.
/// spend persists the dispatched fence and a single command-bound permit.
/// Neither retirement nor timeout may restore eligibility or clear a pin.
typedef RestartPrimitives = ({
  RestartSigning signing,
  RestartRecord Function(Object, R2VaultScope) read,
  Future<RestartWritten> Function(RestartChange, bool Function()) write,
  bool Function(R2VaultImage, Object) evidenceCurrent,
  bool Function(R2VaultImage, R2VaultImage) issued,
  void Function(Object, ControlEvent) control,
  void Function(Object) retire,
});

final class LiveRestart implements RestartVault {
  LiveRestart(
    this.ticket,
    this.scope,
    this.initial,
    Uri origin,
    this._current,
    this._native,
  ) : _channel = LiveRestartChannel(origin, _native.signing) {
    transactions = _Transactions(this);
    try {
      final first = _read();
      if (!sameRestartState(initial, first.state) ||
          first.locked ||
          (scope == R2VaultScope.recovery) != initial.attempted ||
          scope == R2VaultScope.recovery && first.pin == null)
        _deny();
    } catch (_) {
      close();
      _deny();
    }
  }

  final Object ticket;
  final R2VaultScope scope;
  final RestartSnapshot initial;
  final bool Function() _current;
  final RestartPrimitives _native;
  final LiveRestartChannel _channel;
  late final VaultTransactions transactions;
  bool _closed = false, _busy = false, _reading = false, _connected = false;
  Stamp? _fresh;
  Receipt? _receipt;
  RestartEvidence? _verified;
  R2ProtectedRestart? _workspace;
  Never _deny() => throw const FormatException();
  bool _live() => !_closed && _current() && !_closed;

  @override
  String get installation => initial.installation;
  @override
  bool get blocked {
    if (_busy || _closed || _fresh != null) return true;
    try {
      return _read().state.pending != null;
    } catch (_) {
      return true;
    }
  }

  R2VaultImage _read() {
    if (_reading || _closed) _deny();
    _reading = true;
    try {
      if (!_live()) _deny();
      final row = _native.read(ticket, scope);
      final s = row.state;
      final p = s.pending;
      if (installation.isEmpty ||
          !identical(s.session, initial.session) ||
          s.installation != installation ||
          !_live())
        _deny();
      if (p == null) {
        if (s.fence != null || s.attempted || row.pin != null || row.locked)
          _deny();
      } else if (!p.matches(installation) ||
          p.generation >= 9007199254740991 ||
          p.pinEpoch >= 9007199254740991 ||
          s.fence == null ||
          (s.fence == R2Fence.terminal) != row.locked ||
          s.fence == R2Fence.fresh && s.attempted ||
          s.fence == R2Fence.dispatched && !s.attempted ||
          (s.attempted || scope == R2VaultScope.recovery) && row.pin == null ||
          row.pin != null && !sameRestart(row.pin, p))
        _deny();
      return (
        ticket: ticket,
        vault: this,
        scope: scope,
        state: s,
        pin: row.pin,
        locked: row.locked,
      );
    } finally {
      _reading = false;
    }
  }

  bool _same(R2VaultImage expected) => sameRestartImage(_read(), expected);
  bool _owns(R2VaultImage image, Pending p) =>
      !image.locked &&
      p.matches(installation) &&
      sameRestart(image.pin, p) &&
      sameRestart(image.state.pending, p) &&
      _same(image);
  bool _proof(R2VaultImage image, RestartEvidence evidence) =>
      _owns(image, evidence.pending) &&
      _native.evidenceCurrent(image, evidence.proof) &&
      _same(image);

  Future<({R2VaultImage after, RestartWritten result})> _write(
    R2VaultImage before,
    RestartWrite op, {
    String? verifier,
    RestartEvidence? evidence,
    Stamp? stamp,
  }) async {
    if (_busy || _closed || _reading) _deny();
    _busy = true;
    try {
      if (before.locked ||
          !_same(before) ||
          (op == RestartWrite.recover
              ? scope != R2VaultScope.recovery
              : op != RestartWrite.stop && scope != R2VaultScope.binding) ||
          evidence != null && !_proof(before, evidence))
        _deny();
      final result = await _native.write((
        action: op,
        expected: before,
        verifier: verifier,
        evidence: evidence?.proof,
        accepted: stamp,
      ), _live);
      final after = _read();
      if (!identical(after.state.revision, result.revision) ||
          identical(after.state.revision, before.state.revision) ||
          (op == RestartWrite.spend) != (result.permit != null) ||
          (op == RestartWrite.install) != (result.installed != null))
        _deny();
      final p = before.state.pending;
      final q = after.state.pending;
      switch (op) {
        case RestartWrite.seal:
          if (p != null || q == null || after.state.fence != R2Fence.fresh)
            _deny();
        case RestartWrite.pin:
        case RestartWrite.spend:
        case RestartWrite.stop:
        case RestartWrite.install:
          if (p == null || !sameRestart(p, q) || !sameRestart(after.pin, p))
            _deny();
          if (op == RestartWrite.pin && after.state.fence != R2Fence.fresh ||
              op == RestartWrite.spend &&
                  after.state.fence != R2Fence.dispatched ||
              op == RestartWrite.stop &&
                  (!after.locked ||
                      before.state.attempted && !after.state.attempted) ||
              op == RestartWrite.install &&
                  (after.state.fence != before.state.fence ||
                      after.state.attempted != before.state.attempted))
            _deny();
        case RestartWrite.recover:
        case RestartWrite.acknowledge:
          if (p == null || q != null) _deny();
      }
      return (after: after, result: result);
    } catch (_) {
      close();
      _deny();
    } finally {
      _busy = false;
    }
  }

  @override
  Future<void> sealAndPromote(
    String reference, {
    required bool contacts,
    required bool eraseConfigured,
  }) async {
    if (contacts ||
        eraseConfigured ||
        reference.trim().isEmpty ||
        scope != R2VaultScope.binding ||
        _fresh != null)
      _deny();
    final image = _read();
    if (image.state.pending != null) _deny();
    await _write(image, RestartWrite.seal, verifier: reference);
  }

  @override
  Future<Pending?> head() async {
    if (_busy || scope != R2VaultScope.binding) _deny();
    final image = _read();
    final p = image.state.pending;
    if (p == null) return null;
    if (image.locked) _deny();
    if (image.pin != null) return p;
    if (image.state.fence != R2Fence.fresh || image.state.attempted) _deny();
    final issue = await _write(image, RestartWrite.pin);
    if (!_same(issue.after)) _deny();
    return issue.after.state.pending;
  }

  @override
  Future<Stamp?> installFresh(Pending pending, Receipt receipt) async {
    final signed = _verified;
    final image = _read();
    if (signed == null ||
        !identical(_receipt, receipt) ||
        _fresh != null ||
        !_owns(image, pending) ||
        signed.receipt == null ||
        !sameReceipt(signed.receipt!, receipt))
      _deny();
    _receipt = null;
    final changed = await _write(image, RestartWrite.install, evidence: signed);
    final stamp = changed.result.installed!;
    if (!stamp.valid ||
        stamp.account != receipt.account ||
        stamp.device != pending.device ||
        stamp.generation != receipt.generation ||
        stamp.pinEpoch != pending.pinEpoch + 1 ||
        !_same(changed.after)) {
      close();
      _deny();
    }
    return _fresh = stamp;
  }

  @override
  Future<bool> acknowledge(Pending pending, Stamp accepted) async {
    final image = _read();
    final evidence = _verified;
    if (evidence == null ||
        !identical(_fresh, accepted) ||
        !_owns(image, pending))
      _deny();
    _fresh = null;
    final result = await _write(
      image,
      RestartWrite.acknowledge,
      evidence: evidence,
      stamp: accepted,
    );
    _verified = null;
    return _same(result.after);
  }

  /// Handsets use SignedMobile's own entry device and store. Workspace
  /// bindings construct the same guarded protocol for a single ticket.
  R2RestartReconnect workspaceTransport(Duration limit) {
    if (_connected || !_live() || limit <= Duration.zero) _deny();
    _connected = true;
    final source = SealedEntryVault(
      EntryDevice(),
      transactions,
      ticket,
      scope,
      this,
      initial,
    );
    final store = scope == R2VaultScope.binding
        ? bindRestartStore(source, ticket, this, initial, limit)
        : recoverRestartStore(source, ticket, this, initial, limit);
    _workspace = store;
    if (!_live()) {
      store.close();
      _deny();
    }
    return R2RestartReconnect(store, limit);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _fresh = null;
    _receipt = null;
    _verified = null;
    try {
      _workspace?.close();
    } finally {
      try {
        _channel.close();
      } finally {
        _native.retire(ticket);
      }
    }
  }
}

// The signed issuer claims vault and transactions as distinct capabilities.
final class _Transactions implements VaultTransactions {
  _Transactions(this._v);
  final LiveRestart _v;
  R2Eligible? _eligible;
  R2StopDecision? _stop;
  Object? _permit;
  bool _looked = false;
  Never _deny() => throw const FormatException();

  @override
  bool live(Object ticket) => identical(_v.ticket, ticket) && _v._live();
  @override
  R2VaultImage read(Object ticket) {
    if (!identical(ticket, _v.ticket)) _deny();
    return _v._read();
  }

  @override
  bool issuedFrom(R2VaultImage expected, R2VaultImage current) =>
      _v.scope == R2VaultScope.binding &&
      identical(expected.ticket, _v.ticket) &&
      identical(expected.vault, _v) &&
      expected.scope == _v.scope &&
      sameRestartState(expected.state, _v.initial) &&
      expected.pin == null &&
      current.pin != null &&
      current.state.fence == R2Fence.fresh &&
      !identical(expected.state.revision, current.state.revision) &&
      _v._same(current) &&
      _v._native.issued(expected, current) &&
      _v._same(current);

  @override
  bool owns(R2VaultImage expected, Pending pending) =>
      _v._owns(expected, pending);

  @override
  EntryLease acquireLookup(R2VaultImage expected, Pending pending) {
    if (_looked || _v._busy) _deny();
    _looked = true;
    return _v._channel.acquire(
      expected,
      pending,
      null,
      () => owns(expected, pending),
    );
  }

  @override
  R2Outcome? verifyObservation(
    R2VaultImage expected,
    Pending pending,
    Map<String, Object> result,
  ) {
    final evidence = _v._channel.take(dispatch: false);
    if (!owns(expected, pending) ||
        !_v._proof(expected, evidence) ||
        !matchesRestartReply(expected, evidence, result, dispatch: false))
      _deny();
    _v._verified = evidence;
    switch (evidence.finding) {
      case RestartFinding.absent:
        return null;
      case RestartFinding.committed:
        _v._receipt = evidence.receipt;
        return R2Committed(pending, evidence.receipt!);
      case RestartFinding.eligible:
        return _eligible = R2Eligible(pending);
      case RestartFinding.stopped:
        return _stop = R2Terminal(pending);
      case RestartFinding.lockUnknown:
        return _stop = R2LockUnknown(pending);
    }
  }

  @override
  Future<R2VaultReservation> reserve(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
  ) async {
    final evidence = _v._verified;
    if (!identical(authorization, _eligible) ||
        evidence == null ||
        evidence.finding != RestartFinding.eligible ||
        expected.state.fence != R2Fence.fresh ||
        expected.state.attempted ||
        !owns(expected, pending))
      _deny();
    final result = await _v._write(
      expected,
      RestartWrite.spend,
      evidence: evidence,
    );
    final permit = result.result.permit!;
    if (identical(permit, authorization) ||
        identical(permit, evidence.proof) ||
        !_v._same(result.after))
      _deny();
    _permit = permit;
    return (after: result.after, permit: permit);
  }

  @override
  EntryLease consumePermit(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  ) {
    if (!identical(authorization, _eligible) || !identical(permit, _permit))
      _deny();
    _eligible = null;
    _permit = null;
    _v._verified = null;
    return _v._channel.acquire(
      expected,
      pending,
      permit,
      () => owns(expected, pending),
    );
  }

  @override
  R2VaultImage verifyDelivery(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  ) {
    final evidence = _v._channel.take(dispatch: true);
    if (evidence.receipt == null ||
        !sameReceipt(receipt, evidence.receipt!) ||
        !owns(expected, pending) ||
        !_v._proof(expected, evidence))
      _deny();
    _v._receipt = receipt;
    _v._verified = evidence;
    return _v._read();
  }

  @override
  Future<R2VaultImage> terminate(
    R2VaultImage expected,
    Pending pending,
    R2StopDecision decision,
  ) async {
    final evidence = _v._verified;
    if (!identical(decision, _stop) ||
        evidence == null ||
        !owns(expected, pending))
      _deny();
    _stop = null;
    return (await _v._write(
      expected,
      RestartWrite.stop,
      evidence: evidence,
    )).after;
  }

  @override
  Future<R2VaultImage> settle(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  ) async {
    final evidence = _v._verified;
    if (!identical(receipt, _v._receipt) ||
        evidence == null ||
        !expected.state.attempted ||
        !owns(expected, pending))
      _deny();
    _v._receipt = null;
    return (await _v._write(
      expected,
      RestartWrite.recover,
      evidence: evidence,
    )).after;
  }

  @override
  void control(Object ticket, ControlEvent event) {
    if (_v.scope != R2VaultScope.binding || !live(ticket)) _deny();
    _v._native.control(ticket, event);
  }

  @override
  void close(Object ticket) {
    if (!identical(ticket, _v.ticket)) return;
    _eligible = null;
    _permit = null;
    _stop = null;
    _v.close();
  }
}
