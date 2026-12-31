import '../access/controller.dart' show Stamp;
import '../runtime.dart' show PrivateData;
import 'entry_auth.dart' show EntryAuth;

typedef EntryLogoutReceipt = ({Stamp stamp, String op});

/// Native exclusively binds this one-use A3 self logout to the environment,
/// exact stamp, operation and live device. Authenticate the command through
/// the trusted broker and call private ChatHost.EndOwnSession once. Recheck
/// device ownership at commit. Retain unknown outcomes across release for
/// independent reconciliation without retrying the command.
abstract interface class EntryLogoutLease {
  /// Fences command ownership through receipt verification even after ticket
  /// revocation. Never grants access to a replacement session.
  bool current();
  Future<EntryLogoutReceipt?> finish();

  /// Independently verify the authenticated durable commit for this exact
  /// command and receipt. Session closure alone is insufficient.
  bool committed(EntryLogoutReceipt receipt);
  void release();
}

mixin EntryLogout implements PrivateData {
  EntryAuth get editDevice;

  /// Synchronously reserve against the current native binding and issuer.
  EntryLogoutLease reserveLogout(Stamp stamp, String op, EntryAuth device);

  bool _loggingOut = false;

  @override
  Future<bool> revoke(Stamp stamp, String op) async {
    if (_loggingOut) return false;
    _loggingOut = true;
    try {
      if (!stamp.valid || op.length != 32 ||
          !RegExp(r'^[0-9a-f]{32}$').hasMatch(op)) return false;
      final device = editDevice;
      bool bound() => device.entryCurrent() && identical(editDevice, device);
      if (!bound()) return false;
      final lease = reserveLogout(stamp, op, device);
      try {
        bool live() => bound() && lease.current() && bound();
        if (!live()) return false;
        final receipt = await lease.finish();
        if (!live() || receipt == null || receipt.op != op) return false;
        final echo = receipt.stamp;
        if (echo.account != stamp.account ||
            echo.device != stamp.device ||
            echo.session != stamp.session ||
            echo.generation != stamp.generation ||
            echo.epoch != stamp.epoch ||
            echo.pinEpoch != stamp.pinEpoch) return false;
        return live() && lease.committed(receipt) && live();
      } finally {
        lease.release();
      }
    } catch (_) {
      return false;
    } finally {
      _loggingOut = false;
    }
  }
}
