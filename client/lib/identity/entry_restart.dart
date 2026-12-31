import '../restart_store.dart';
import '../restart_reconnect.dart';
import '../restart/controller.dart';
import 'entry_device.dart';

/// The protected provider must validate the external image for read-only
/// acquisition and durably consume the proof-bound permit before dispatch.
/// At commit it must verify signed evidence and atomically check the pin,
/// current image and permissions. Never retry, issue grants or log evidence.
final class EntryRestartDevice {
  final EntryDevice device;
  const EntryRestartDevice(this.device);

  static bool _same(Pending? a, Pending b) =>
      a != null &&
      a.install == b.install &&
      a.operation == b.operation &&
      a.origin == b.origin &&
      a.oldAccount == b.oldAccount &&
      a.device == b.device &&
      a.generation == b.generation &&
      a.pinEpoch == b.pinEpoch;

  static void _validate(R2VaultImage expected, Pending pending) {
    final state = expected.state;
    if (expected.locked ||
        !pending.matches(state.installation) ||
        !_same(state.pending, pending) ||
        !_same(expected.pin, pending) ||
        !((state.fence == R2Fence.fresh && !state.attempted) ||
            (state.fence == R2Fence.dispatched && state.attempted))) {
      throw const FormatException();
    }
  }

  static bool _matches(Map<String, Object> fields, Pending pending) =>
      fields.length == 3 &&
      fields['operation_id'] == pending.operation &&
      fields['generation'] is int &&
      fields['generation'] == pending.generation &&
      fields['protected_authorization'] == pending.origin;

  static EntryLease _acquire(
    EntryLease Function() acquire,
    bool Function() current,
  ) {
    if (!current()) throw const FormatException();
    final lease = acquire();
    try {
      if (!current()) throw const FormatException();
      return lease;
    } catch (_) {
      lease.release();
      throw const FormatException();
    }
  }

  Future<Map<String, Object>> inspect(
    R2VaultImage expected,
    Pending pending,
    EntryLease Function() acquire,
    bool Function() current,
  ) async {
    try {
      _validate(expected, pending);
      if (!current()) throw const FormatException();
      final result = await device.send(
        'restart',
        () => _acquire(acquire, current),
        (fields) => _matches(fields, pending),
      );
      if (!current()) throw const FormatException();
      if (result['state'] == 'eligible' &&
          (expected.scope == R2VaultScope.recovery ||
              expected.state.fence == R2Fence.dispatched)) {
        throw const FormatException();
      }
      if (result['state'] == 'committed' &&
          (result['generation'] != pending.generation + 1 ||
              (result['receipt_id'] as String).isEmpty ||
              (result['cutover_seq'] as int) < 1)) {
        throw const FormatException();
      }
      return result;
    } catch (_) {
      throw const FormatException();
    }
  }

  Future<Receipt> dispatch(
    R2VaultImage expected,
    Pending pending,
    R2Eligible authorization,
    Object permit,
    EntryLease Function(Object) consume,
    bool Function() current,
  ) async {
    try {
      _validate(expected, pending);
      if (expected.scope != R2VaultScope.binding ||
          expected.state.fence != R2Fence.dispatched ||
          !expected.state.attempted ||
          !_same(authorization.pending, pending) ||
          !current()) {
        throw const FormatException();
      }
      final result = await device.send(
        'restartAccount',
        () => _acquire(() => consume(permit), current),
        (fields) => _matches(fields, pending),
      );
      if (!current()) throw const FormatException();
      final account = result['account'] as String;
      final receipt = result['receipt'] as String;
      final generation = result['generation'] as int;
      final sequence = result['cutoverSeq'] as int;
      if (result['operation'] != pending.operation ||
          result['device'] != pending.device ||
          account.isEmpty ||
          account == pending.oldAccount ||
          generation != pending.generation + 1 ||
          receipt.isEmpty ||
          sequence < 1) {
        throw const FormatException();
      }
      return Receipt(
        pending.operation,
        pending.device,
        account,
        receipt,
        generation,
        sequence,
      );
    } catch (_) {
      throw const FormatException();
    }
  }
}
