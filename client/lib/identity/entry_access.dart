import 'entry_device.dart';
import '../access/controller.dart';
import '../runtime.dart' show ControlBlock;

/// The native provider must reserve a one-use unlock binding for the exact
/// revision and flow, and atomically enforce monotonic control revisions in
/// a durable commit bound to the operation key and device. It must expose
/// the protected issued stamp or sealed restart reference exactly once for
/// that committed operation, and invalidate stale or unused results.
/// The host resolves both timestamps in the same canonical server units.
final class EntryAccess {
  final EntryDevice _device;

  const EntryAccess(this._device);

  static void _check(bool Function() current) {
    if (!current()) throw const FormatException();
  }

  static Duration _delay(
    Map<String, Object> result,
    bool Function() current,
    Duration Function(int serverTime, int until) remaining,
  ) {
    final serverTime = result['server_time'] as int;
    final until = result['locked_until'] as int;
    if (until <= serverTime) throw const FormatException();
    _check(current);
    final delay = remaining(serverTime, until);
    _check(current);
    if (delay <= Duration.zero) throw const FormatException();
    return delay;
  }

  Future<Reply> unlock(
    EntryLease Function() reserve,
    int revision,
    String? flow,
    Stamp? Function() issued,
    String? Function() sealedRestart,
    bool Function() current, {
    required Duration Function(int serverTime, int until) remaining,
  }) async {
    try {
      _check(current);
      final result = await _device.send('unlock', reserve, (fields) {
        _check(current);
        return fields['revision'] is int &&
            fields['revision'] == revision &&
            (flow == null
                ? !fields.containsKey('flow_id')
                : fields['flow_id'] == flow);
      });
      _check(current);
      switch (result['state']) {
        case 'open':
          _check(current);
          final stamp = issued();
          _check(current);
          if (stamp == null ||
              !stamp.valid ||
              stamp.generation != result['generation'] ||
              stamp.epoch != result['epoch'] ||
              stamp.pinEpoch != result['pin_epoch']) {
            throw const FormatException();
          }
          return Reply(Answer.open, stamp: stamp);
        case 'start_over':
          _check(current);
          final ref = sealedRestart();
          _check(current);
          if (ref == null || ref.trim().isEmpty) {
            throw const FormatException();
          }
          return Reply(Answer.startOver, restartRef: ref);
        case 'timed':
          return Reply(
            Answer.timed,
            remaining: _delay(result, current, remaining),
          );
        case 'locked':
          return const Reply(Answer.locked);
        case 'revoked':
          return const Reply(Answer.revoked);
        case 'wrong':
          return const Reply(Answer.wrong);
        case 'unavailable':
          return const Reply(Answer.unavailable);
        default:
          throw const FormatException();
      }
    } catch (_) {
      throw const FormatException();
    }
  }

  Future<ControlBlock> refresh(
    EntryLease Function() reserve,
    bool Function() current,
    Duration Function(int serverTime, int until) remaining,
  ) async {
    try {
      _check(current);
      final result = await _device.send('refreshLocked', reserve, (fields) {
        _check(current);
        return fields.length == 1 && fields.containsKey('operation_id');
      });
      _check(current);
      final next = switch (result['state']) {
        'pin' => Gate.pin,
        'timed' => Gate.timed,
        'remote' => Gate.remote,
        'revoked' => Gate.revoked,
        _ => throw const FormatException(),
      };
      return (
        revision: result['control_revision'] as int,
        next: next,
        delay: next == Gate.timed ? _delay(result, current, remaining) : null,
      );
    } catch (_) {
      throw const FormatException();
    }
  }
}
