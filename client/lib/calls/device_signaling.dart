import 'exchange.dart';
import 'leg_binding.dart';

typedef DeviceCallGrant = ({
  CallEvidence evidence,
  void Function() Function(void Function() revoke) watch,
  void Function() release,
});

mixin DeviceSignaling implements RTDevice {
  final Set<String> _pendingCalls = <String>{};

  // Consume the exact hardware transport binding for mode, URI, encoded body
  // and operation, together with the current leg lease or fresh, unexpired
  // ring grant for the encoded call and revision, even after local silence.
  // Notify revocation synchronously, including during registration. Release
  // locally without retrying or restoring the consumed binding.
  DeviceCallGrant? claimCall(String mode, Uri uri, String body, String operation);

  @override
  Future<T?> send<T extends Object>(
    String op,
    Map<String, Object> body,
    String operation,
  ) async {
    final String mode;
    switch (op) {
      case 'issueCallGrant':
      case 'revokeCallGrant':
      case 'reportMedia':
      case 'endCall':
      case 'leaveCallRoom':
      case 'signalCall':
        mode = 'leg';
        break;
      case 'declineCall':
        mode = 'ring';
        break;
      default:
        return null;
    }
    if (operation.isEmpty || !_pendingCalls.add(operation)) return null;

    final exchange = CallExchange();
    DeviceCallGrant? grant;
    void Function()? unsubscribe;
    var revoked = false;
    T? result;

    void revoke() {
      revoked = true;
      try {
        exchange.close();
      } catch (_) {
        revoked = true;
      }
    }

    bool active() {
      final proof = grant?.evidence;
      if (revoked || proof == null) return false;
      if (!proof.current() || revoked) {
        revoke();
        return false;
      }
      return true;
    }

    try {
      final fields = Map<String, Object>.unmodifiable(body);
      final call = fields['call'];
      final revision = fields['revision'];
      if (call is! String || call.isEmpty ||
          ((mode == 'ring' || op == 'endCall' || op == 'leaveCallRoom') &&
              (revision is! int || revision <= 0))) {
        return null;
      }
      final reply = await exchange.run(op, fields, operation,
          (requested, uri, encoded, key) {
        if (revoked || grant != null || requested != mode || key != operation) {
          return null;
        }
        final claimed = claimCall(requested, uri, encoded, operation);
        grant = claimed;
        if (claimed == null || !active()) return null;
        unsubscribe = claimed.watch(revoke);
        if (!active()) return null;
        final proof = claimed.evidence;
        return (
          credential: proof.credential,
          device: proof.device,
          current: active,
        );
      });
      if (active() && reply is T) result = reply;
    } catch (_) {
      revoked = true;
    } finally {
      try {
        unsubscribe?.call();
      } catch (_) {
        revoked = true;
      }
      try {
        if (!active()) revoked = true;
      } catch (_) {
        revoked = true;
      }
      try {
        grant?.release();
      } catch (_) {
        revoked = true;
      } finally {
        _pendingCalls.remove(operation);
      }
    }
    return revoked ? null : result;
  }
}
