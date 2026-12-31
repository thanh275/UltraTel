import '../access/controller.dart' show Stamp;
import '../runtime.dart' show PrivateData;
import 'controller.dart';
import 'entry_auth.dart' show EntryAuth;

/// Native binds the immutable command, exact stamp, purpose, device, target
/// and flow. Recheck current ownership and fresh purpose-bound open-PIN
/// authorization through signing and commit. Never accept an erase-PIN proof.
/// Each input is an opaque one-use reference bound to this command and stage.
/// Revalidate its ownership and binding at consumption. Null means explicit
/// user cancellation. Release invalidates unused refs and retains pending
/// operations for authenticated reconciliation after ambiguous outcomes.
abstract interface class EntryEditLease {
  String get op;
  bool current();
  bool authorized(Step grant);
  /// Independently verify the authenticated durable receipt for this exact
  /// operation and grant. A closed controller is insufficient evidence.
  bool committed(Step grant);
  Future<String?> input(Stage stage, Step? grant);
  void release();
}

mixin EntryEdit implements PrivateData {
  EntryAuth get editDevice;

  /// Synchronously reserve once against native current ownership, binding
  /// all four arguments to the same immutable command across every phase.
  EntryEditLease reserveEdit(
    Stamp stamp,
    Purpose purpose,
    String op,
    EntryAuth device,
  );

  bool _editing = false;

  @override
  Future<bool> change(Stamp stamp, Purpose purpose, String op) async {
    if (_editing) return false;
    _editing = true;
    try {
      if (!stamp.valid || op.isEmpty || !const {
        Purpose.phone,
        Purpose.email,
        Purpose.openPin,
        Purpose.erasePin,
      }.contains(purpose)) return false;
      final device = editDevice;
      bool bound() => stamp.valid && device.entryCurrent() &&
          identical(editDevice, device);
      if (!bound()) return false;
      final lease = reserveEdit(stamp, purpose, op, device);
      try {
        bool live() => bound() && lease.op == op && lease.current() && bound();
        if (!live()) return false;
        final platform = switch (device.platformCode) {
          'IP' => Platform.ip,
          'AN' => Platform.an,
          'PA' => Platform.pa,
          'TA' => Platform.ta,
          'MC' => Platform.mc,
          'WN' => Platform.wn,
          'WB' => Platform.web,
          _ => throw const FormatException(),
        };
        final controller = IdentityController(platform, device);
        if (!live()) return false;
        await controller.bootstrap();
        if (!live() || controller.screen != Stage.number) return false;
        final initial = await lease.input(Stage.number, null);
        if (!live() || initial == null || initial.isEmpty) return false;
        final grant = await device.beginAccountEdit(stamp, purpose, initial);
        final otpStage = purpose == Purpose.phone ? Stage.sms : Stage.email;
        if (!live() || grant.flow.isEmpty || grant.purpose != purpose ||
            grant.next != otpStage) return false;
        bool stillAuthorized(Step step) => identical(step, grant) &&
            live() && lease.authorized(step) && live();
        controller.acceptEditGrant(grant, stillAuthorized);
        if (controller.screen != otpStage || !stillAuthorized(grant)) {
          return false;
        }
        final otp = await lease.input(otpStage, grant);
        if (!stillAuthorized(grant)) return false;
        if (otp == null) {
          await device.cancel(grant.flow);
          live();
          return false;
        }
        if (otp.isEmpty || otp == initial) return false;
        await controller.advance(otp);
        if (!live() || controller.screen != Stage.edit ||
            !stillAuthorized(grant)) return false;
        final value = await lease.input(Stage.edit, grant);
        if (!stillAuthorized(grant)) return false;
        if (value == null) {
          await device.cancel(grant.flow);
          live();
          return false;
        }
        if (value.isEmpty || value == initial || value == otp) return false;
        await controller.advance(value);
        return live() && controller.screen == Stage.closed &&
            lease.committed(grant) && live();
      } finally {
        lease.release();
      }
    } catch (_) {
      return false;
    } finally {
      _editing = false;
    }
  }
}
