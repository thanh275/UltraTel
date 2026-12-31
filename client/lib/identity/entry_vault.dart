import '../restart/controller.dart';
import '../restart_reconnect.dart';
import '../restart_store.dart';
import 'entry_device.dart';
import 'entry_restart.dart';

/// Internal adapter for the trusted protected host only.
abstract base class EntryVault implements R2VaultCapability {
  final EntryRestartDevice transport;
  bool _busy = false;

  EntryVault(EntryDevice device) : transport = EntryRestartDevice(device);

  /// Native: atomically check the live ticket, scope, vault, permissions,
  /// entire expected image, exact command and independently persisted pin.
  bool owns(R2VaultImage expected, Pending pending);

  /// Native: recheck ownership atomically and acquire a read-only lease.
  /// Bind revocation and commit to the same protected command and image.
  EntryLease acquireLookup(R2VaultImage expected, Pending pending);

  /// Native: atomically recheck binding ownership and durably consume the
  /// one-use permit bound to this exact authorization instance and command.
  /// Never restore the permit on release or ambiguous delivery.
  EntryLease consumePermit(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  );

  /// Native: authenticate the observation against independently persisted
  /// proof under current ownership. Restore the actual fresh account and
  /// verify its receipt for committed results. Throw on unverifiable evidence.
  R2Outcome? verifyObservation(
    R2VaultImage expected,
    Pending pending,
    Map<String, Object> result,
  );

  /// Native: atomically verify ownership and independently persisted signed
  /// delivery proof for this exact receipt and command. Return the durable
  /// post-image only after confirming commit, permissions, lock order and pin.
  R2VaultImage verifyDelivery(
    R2VaultImage expected,
    Pending pending,
    Receipt receipt,
  );

  static bool _same(Pending? a, Pending b) =>
      a != null &&
      a.install == b.install &&
      a.operation == b.operation &&
      a.origin == b.origin &&
      a.oldAccount == b.oldAccount &&
      a.device == b.device &&
      a.generation == b.generation &&
      a.pinEpoch == b.pinEpoch;

  bool _current(R2VaultImage image, Pending pending) =>
      live(image.ticket) && owns(image, pending) && live(image.ticket);

  static bool _validReceipt(Pending pending, Receipt receipt) =>
      receipt.operation == pending.operation &&
      receipt.device == pending.device &&
      receipt.account.isNotEmpty &&
      receipt.account != pending.oldAccount &&
      receipt.generation == pending.generation + 1 &&
      receipt.receipt.isNotEmpty &&
      receipt.cutoverSeq > 0;

  @override
  Future<R2VaultObservation> lookup(
    R2VaultImage expected,
    Pending pending,
  ) async {
    if (_busy) throw const FormatException();
    _busy = true;
    try {
      bool current() => _current(expected, pending);
      if (!current()) throw const FormatException();
      final result = await transport.inspect(
        expected,
        pending,
        () => acquireLookup(expected, pending),
        current,
      );
      if (!current()) throw const FormatException();
      final outcome = verifyObservation(expected, pending, result);
      if (outcome != null && !_same(outcome.pending, pending)) {
        throw const FormatException();
      }
      final valid = switch (result['state']) {
        'eligible' => outcome is R2Eligible &&
            expected.scope == R2VaultScope.binding &&
            expected.state.fence == R2Fence.fresh &&
            !expected.state.attempted,
        'stopped' => outcome is R2Terminal,
        'lock_unknown' => outcome is R2LockUnknown,
        'absent' => outcome == null,
        'committed' => outcome is R2Committed &&
            _validReceipt(pending, outcome.receipt) &&
            outcome.receipt.receipt == result['receipt_id'] &&
            outcome.receipt.generation == result['generation'] &&
            outcome.receipt.cutoverSeq == result['cutover_seq'],
        _ => false,
      };
      if (!valid || !current()) throw const FormatException();
      return (expected: expected, outcome: outcome);
    } catch (_) {
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }

  @override
  Future<R2VaultDelivery> dispatch(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
  ) async {
    if (_busy) throw const FormatException();
    _busy = true;
    try {
      bool current() => _current(expected, pending);
      if (expected.scope != R2VaultScope.binding ||
          expected.state.fence != R2Fence.dispatched ||
          !expected.state.attempted ||
          !_same(authorization.pending, pending) ||
          !current()) {
        throw const FormatException();
      }
      final receipt = await transport.dispatch(
        expected,
        pending,
        authorization,
        permit,
        (token) => consumePermit(expected, pending, authorization, token),
        current,
      );
      if (!current() || !_validReceipt(pending, receipt)) {
        throw const FormatException();
      }
      final after = verifyDelivery(expected, pending, receipt);
      if (!identical(after.ticket, expected.ticket) ||
          !identical(after.vault, expected.vault) ||
          after.scope != expected.scope ||
          after.locked ||
          after.state.fence != R2Fence.dispatched ||
          !after.state.attempted ||
          !pending.matches(after.state.installation) ||
          !_same(after.state.pending, pending) ||
          !_same(after.pin, pending) ||
          !_current(after, pending)) {
        throw const FormatException();
      }
      return (
        expected: expected,
        after: after,
        outcome: R2Committed(pending, receipt),
      );
    } catch (_) {
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }
}
