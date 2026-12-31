import '../installed.dart' show ControlEvent;
import '../restart/controller.dart' show Pending, Receipt, RestartVault;
import '../restart_host.dart' show RestartSnapshot;
import '../restart_reconnect.dart';
import '../restart_store.dart';
import 'entry_device.dart';
import 'entry_vault.dart';

/// Independently provisioned for one ticket, scope, vault and session.
/// Every operation atomically rechecks lifetime, permissions, the entire
/// expected image and the independent pin at use and through commit.
/// The issuer owns durable CAS, proof and permit identity, readback and
/// synchronous revocation of outstanding transactions and leases.
abstract interface class VaultTransactions {
  bool live(Object ticket);
  R2VaultImage read(Object ticket);
  bool issuedFrom(R2VaultImage expected, R2VaultImage current);
  bool owns(R2VaultImage expected, Pending pending);
  EntryLease acquireLookup(R2VaultImage expected, Pending pending);
  EntryLease consumePermit(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  );
  R2Outcome? verifyObservation(
    R2VaultImage expected,
    Pending pending,
    Map<String, Object> result,
  );
  R2VaultImage verifyDelivery(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  );
  Future<R2VaultReservation> reserve(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
  );
  Future<R2VaultImage> terminate(
    R2VaultImage expected,
    Pending pending,
    R2StopDecision decision,
  );
  Future<R2VaultImage> settle(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  );
  void control(Object ticket, ControlEvent event);
  void close(Object ticket);
}

final class SealedEntryVault extends EntryVault {
  final VaultTransactions _transactions;
  final Object _ticket;
  final R2VaultScope _scope;
  final RestartVault _vault;
  final RestartSnapshot _initial;
  bool _closed = false;

  SealedEntryVault(
    EntryDevice device,
    this._transactions,
    this._ticket,
    this._scope,
    this._vault,
    this._initial,
  ) : super(device) {
    try {
      final image = read(_ticket);
      if (!_sameState(image.state, _initial) || image.locked) _deny();
      if (_scope == R2VaultScope.binding) {
        if (_initial.attempted ||
            (_initial.pending != null && _initial.fence != R2Fence.fresh)) {
          _deny();
        }
      } else if (_initial.pending == null ||
          image.pin == null ||
          !_initial.attempted) {
        _deny();
      }
    } catch (_) {
      close(_ticket);
      rethrow;
    }
  }

  Never _deny() => throw const FormatException();

  static bool _same(Pending? a, Pending? b) {
    if (a == null || b == null) return a == null && b == null;
    return a.install == b.install &&
        a.operation == b.operation &&
        a.origin == b.origin &&
        a.oldAccount == b.oldAccount &&
        a.device == b.device &&
        a.generation == b.generation &&
        a.pinEpoch == b.pinEpoch;
  }

  static bool _sameState(RestartSnapshot a, RestartSnapshot b) =>
      identical(a.session, b.session) &&
      identical(a.revision, b.revision) &&
      a.installation == b.installation &&
      _same(a.pending, b.pending) &&
      a.fence == b.fence &&
      a.attempted == b.attempted;

  static bool _sameImage(R2VaultImage a, R2VaultImage b) =>
      identical(a.ticket, b.ticket) &&
      identical(a.vault, b.vault) &&
      identical(a.scope, b.scope) &&
      _sameState(a.state, b.state) &&
      _same(a.pin, b.pin) &&
      a.locked == b.locked;

  static bool _validReceipt(Pending p, Receipt r) =>
      r.operation == p.operation &&
      r.device == p.device &&
      r.account.isNotEmpty &&
      r.account != p.oldAccount &&
      r.generation == p.generation + 1 &&
      r.receipt.isNotEmpty &&
      r.cutoverSeq > 0;

  bool _active(Object ticket) =>
      !_closed &&
      identical(ticket, _ticket) &&
      _initial.installation.isNotEmpty &&
      _vault.installation == _initial.installation &&
      _transactions.live(_ticket) &&
      !_closed;

  void _validate(R2VaultImage image) {
    final state = image.state;
    final pending = state.pending;
    if (!identical(image.ticket, _ticket) ||
        !identical(image.scope, _scope) ||
        !identical(image.vault, _vault) ||
        !identical(state.session, _initial.session) ||
        state.installation != _initial.installation ||
        _vault.installation != _initial.installation) {
      _deny();
    }
    if (pending == null) {
      if (state.fence != null || state.attempted || image.pin != null || image.locked) {
        _deny();
      }
      return;
    }
    if (!pending.matches(_initial.installation) ||
        state.fence == null ||
        (image.pin != null && !_same(image.pin, pending)) ||
        (_scope == R2VaultScope.recovery && image.pin == null) ||
        (state.fence == R2Fence.dispatched && !state.attempted) ||
        (state.fence == R2Fence.terminal) != image.locked) {
      _deny();
    }
  }

  @override
  bool live(Object ticket) {
    try {
      read(ticket);
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  R2VaultImage read(Object ticket) {
    if (!_active(ticket)) _deny();
    final image = _transactions.read(_ticket);
    _validate(image);
    if (!_active(ticket)) _deny();
    return image;
  }

  void _current(R2VaultImage expected) {
    _validate(expected);
    if (!_sameImage(expected, read(_ticket))) _deny();
  }

  @override
  bool issuedFrom(R2VaultImage expected, R2VaultImage current) {
    try {
      if (_scope != R2VaultScope.binding ||
          !_sameState(expected.state, _initial) ||
          expected.pin != null ||
          expected.locked ||
          expected.state.attempted ||
          (expected.state.pending != null &&
              expected.state.fence != R2Fence.fresh) ||
          current.pin == null ||
          current.locked ||
          current.state.attempted ||
          current.state.fence != R2Fence.fresh ||
          !_same(current.pin, current.state.pending) ||
          identical(expected.state.revision, current.state.revision) ||
          (expected.state.pending != null &&
              !_same(expected.state.pending, current.state.pending))) {
        return false;
      }
      _validate(expected);
      _current(current);
      if (!_transactions.issuedFrom(expected, current)) return false;
      _current(current);
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  bool owns(R2VaultImage expected, Pending pending) {
    try {
      if (expected.locked ||
          !pending.matches(_initial.installation) ||
          !_same(expected.state.pending, pending) ||
          !_same(expected.pin, pending) ||
          expected.state.fence == R2Fence.terminal ||
          (_scope == R2VaultScope.recovery && !expected.state.attempted)) {
        return false;
      }
      _current(expected);
      if (!_transactions.owns(expected, pending)) return false;
      _current(expected);
      return true;
    } catch (_) {
      return false;
    }
  }

  void _command(R2VaultImage expected, Pending pending) {
    if (!owns(expected, pending)) _deny();
  }

  void _dispatched(R2VaultImage image, Pending pending) {
    if (_scope != R2VaultScope.binding ||
        image.state.fence != R2Fence.dispatched ||
        !image.state.attempted) {
      _deny();
    }
    _command(image, pending);
  }

  EntryLease _lease(
    R2VaultImage expected,
    Pending pending,
    EntryLease Function() acquire,
  ) {
    _command(expected, pending);
    final lease = acquire();
    try {
      _command(expected, pending);
      return lease;
    } catch (_) {
      lease.release();
      rethrow;
    }
  }

  @override
  EntryLease acquireLookup(R2VaultImage expected, Pending pending) {
    final state = expected.state;
    if (!((state.fence == R2Fence.fresh && !state.attempted) ||
        (state.fence == R2Fence.dispatched && state.attempted))) {
      _deny();
    }
    return _lease(
      expected,
      pending,
      () => _transactions.acquireLookup(expected, pending),
    );
  }

  @override
  EntryLease consumePermit(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  ) {
    if (_scope != R2VaultScope.binding ||
        expected.state.fence != R2Fence.dispatched ||
        !expected.state.attempted ||
        !_same(authorization.pending, pending)) {
      _deny();
    }
    return _lease(
      expected,
      pending,
      () => _transactions.consumePermit(expected, pending, authorization, permit),
    );
  }

  @override
  R2Outcome? verifyObservation(
    R2VaultImage expected,
    Pending pending,
    Map<String, Object> result,
  ) {
    _command(expected, pending);
    final outcome = _transactions.verifyObservation(expected, pending, result);
    if ((outcome != null && !_same(outcome.pending, pending)) ||
        (outcome is R2Committed && !_validReceipt(pending, outcome.receipt)) ||
        (outcome is R2Eligible &&
            (_scope != R2VaultScope.binding ||
                expected.state.fence != R2Fence.fresh ||
                expected.state.attempted))) {
      _deny();
    }
    _command(expected, pending);
    return outcome;
  }

  @override
  R2VaultImage verifyDelivery(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  ) {
    if (!_validReceipt(pending, receipt)) _deny();
    _dispatched(expected, pending);
    final after = _transactions.verifyDelivery(expected, pending, receipt);
    _dispatched(after, pending);
    return after;
  }

  @override
  Future<R2VaultReservation> reserve(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
  ) async {
    if (_scope != R2VaultScope.binding ||
        expected.state.fence != R2Fence.fresh ||
        expected.state.attempted ||
        !_same(authorization.pending, pending)) {
      _deny();
    }
    _command(expected, pending);
    final result = await _transactions.reserve(expected, pending, authorization);
    if (identical(expected.state.revision, result.after.state.revision)) {
      _deny();
    }
    _dispatched(result.after, pending);
    return result;
  }

  @override
  Future<R2VaultImage> terminate(
    R2VaultImage expected,
    Pending pending,
    R2StopDecision decision,
  ) async {
    if (!_same(decision.pending, pending)) _deny();
    _command(expected, pending);
    final after = await _transactions.terminate(expected, pending, decision);
    if (identical(expected.state.revision, after.state.revision) ||
        after.state.fence != R2Fence.terminal ||
        !after.locked ||
        (expected.state.attempted && !after.state.attempted) ||
        !_same(after.state.pending, pending) ||
        !_same(after.pin, pending)) {
      _deny();
    }
    _current(after);
    return after;
  }

  @override
  Future<R2VaultImage> settle(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  ) async {
    if (_scope != R2VaultScope.recovery ||
        !expected.state.attempted ||
        !_validReceipt(pending, receipt)) {
      _deny();
    }
    _command(expected, pending);
    final after = await _transactions.settle(expected, pending, receipt);
    if (identical(expected.state.revision, after.state.revision) ||
        after.state.pending != null ||
        after.state.fence != null ||
        after.state.attempted ||
        after.pin != null ||
        after.locked) {
      _deny();
    }
    _current(after);
    return after;
  }

  @override
  void control(Object ticket, ControlEvent event) {
    if (_scope != R2VaultScope.binding || !live(ticket)) _deny();
    _transactions.control(_ticket, event);
  }

  @override
  void close(Object ticket) {
    if (_closed || !identical(ticket, _ticket)) return;
    _closed = true;
    _transactions.close(_ticket);
  }
}
