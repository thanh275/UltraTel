import '../access/controller.dart' show Stamp;
import '../calls/exchange.dart';
import '../calls/session_signaling.dart';
import '../runtime.dart' show ProtectedPrivateData;
import 'private_plan.dart';
import 'session_transfer.dart';

final class PrivateTransfers {
  final _transfers = <SessionTransfer>{};
  final _calls = <CallExchange>{};
  bool _cancelling = false;
  bool _failed = false;

  bool handles(String op) =>
      isPrivateRequest(op) || isSessionCall(op) || isDeviceCall(op);

  Future<T> run<T>(
    Stamp stamp, ProtectedPrivateData store, bool Function() live,
    String op, Map<String, Object> fields, String? key,
  ) async {
    try {
      if (_cancelling || _failed || isDeviceCall(op) ||
          !isPrivateRequest(op) && !isSessionCall(op)) {
        throw const FormatException();
      }
      final transfer = isPrivateRequest(op) ? SessionTransfer() : null;
      final call = transfer == null ? CallExchange() : null;
      if (transfer != null) {
        _transfers.add(transfer);
      } else {
        _calls.add(call!);
      }
      bool active() => !_cancelling && !_failed && stamp.valid &&
          (transfer != null ? _transfers.contains(transfer) : _calls.contains(call));
      bool owned() => active() && live() && active();
      try {
        final Object result;
        try {
          if (!owned()) throw const FormatException();
          if (transfer != null) {
            final plan = privatePlan(stamp, op, fields, key, store, owned);
            if (!owned()) throw const FormatException();
            result = await transfer.run(stamp, store, owned, plan, key);
          } else {
            result = await runSessionCall(call!, stamp, store, owned, op, fields, key);
          }
          if (!owned()) throw const FormatException();
        } finally {
          if (transfer != null && _transfers.contains(transfer)) transfer.close();
          if (call != null && _calls.contains(call)) call.close();
        }
        if (!owned()) throw const FormatException();
        return result as T;
      } finally {
        if (transfer != null) _transfers.remove(transfer);
        if (call != null) _calls.remove(call);
      }
    } catch (_) {
      throw const FormatException();
    }
  }

  void cancelAll() {
    if (_cancelling) return;
    _cancelling = true;
    try {
      final transfers = _transfers.toList(growable: false);
      final calls = _calls.toList(growable: false);
      _transfers.clear();
      _calls.clear();
      for (final transfer in transfers) {
        try {
          transfer.close();
        } catch (_) {
          _failed = true;
        }
      }
      for (final call in calls) {
        try {
          call.close();
        } catch (_) {
          _failed = true;
        }
      }
      if (_failed) throw const FormatException();
    } catch (_) {
      _failed = true;
      throw const FormatException();
    } finally {
      _cancelling = false;
    }
  }
}
