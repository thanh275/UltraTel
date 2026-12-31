import 'entry_exchange.dart';
import 'entry_sign.dart';

/// The trusted provider must atomically and durably verify ownership, bind the
/// proof/signature to the HTTP method, URI, operation key and exact content,
/// and enforce a monotonic revision when committing. Notify revocation
/// synchronously, including during registration. Release must never clear
/// ambiguous operation status.
typedef EntryLease = ({
  String op,
  String key,
  Map<String, Object> fields,
  EntrySigner sign,
  bool Function() current,
  void Function() Function(void Function()) watch,
  bool Function(Map<String, Object> result) commit,
  void Function() release,
});

final class EntryDevice {
  bool _busy = false;

  Future<Map<String, Object>> send(
    String op,
    EntryLease Function() acquire,
    bool Function(Map<String, Object> fields) matches,
  ) async {
    if (_busy) throw const FormatException();
    _busy = true;
    try {
      final exchange = EntryExchange();
      final lease = acquire();
      void Function()? unsubscribe;
      var revoked = false;
      var released = false;
      late final Map<String, Object> result;

      void revoke() {
        revoked = true;
        try {
          exchange.close();
        } catch (_) {
          revoked = true;
        }
      }

      bool live() {
        if (revoked || released) return false;
        try {
          if (lease.current() && !revoked && !released) return true;
        } catch (_) {
          revoke();
          return false;
        }
        revoke();
        return false;
      }

      void requireLive() {
        if (!live()) throw const FormatException();
      }

      try {
        requireLive();
        if (lease.op != op || lease.key.isEmpty) throw const FormatException();
        unsubscribe = lease.watch(revoke);
        requireLive();
        final fields = Map<String, Object>.unmodifiable(lease.fields);
        requireLive();
        if (lease.key != fields['operation_id']) throw const FormatException();
        final matched = matches(fields);
        requireLive();
        if (!matched) throw const FormatException();
        result = await exchange.run(op, lease.key, fields, lease.sign, live);
        requireLive();
        final committed = lease.commit(result);
        requireLive();
        if (!committed) throw const FormatException();
      } finally {
        try {
          try {
            exchange.close();
            requireLive();
          } finally {
            unsubscribe?.call();
          }
        } finally {
          try {
            requireLive();
          } finally {
            released = true;
            lease.release();
          }
        }
      }
      if (revoked) throw const FormatException();
      return result;
    } catch (_) {
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }
}
