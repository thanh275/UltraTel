import 'identity/active_device.dart' show ActiveDevice;
import 'identity/device_authority.dart' show DeviceAuthority;
import 'identity/phone_install.dart' show PhoneInstallation;
import 'identity/phone_admission.dart' show PhoneAdmission, PhoneAuthority;
import 'chat/active_store.dart' show ActiveStore, StoreTransactions;
import 'chat/store_views.dart' show StoreViewsSource;
import 'chat/store_actions.dart' show StoreActionsSource;
import 'calls/active_calls.dart' show ActiveCalls, CallHardware;

typedef BundleInputs = ({
  DeviceAuthority device,
  StoreViewsSource views,
  StoreActionsSource actions,
  StoreTransactions transactions,
  CallHardware hardware,
  PhoneAuthority? phone,
});

final class ActiveBundle {
  static final _claimed = Expando<bool>();

  final ActiveDevice device;
  final ActiveStore data;
  final ActiveCalls calls;
  bool _closed = false;

  ActiveBundle._(this.device, this.data, this.calls);

  factory ActiveBundle(
    BundleInputs inputs,
    String platform,
    String environment,
    PhoneInstallation? installation,
    bool Function() current,
  ) {
    final mobile = const {'IP', 'AN', 'TA', 'PA'}.contains(platform);
    final authority = inputs.phone;
    if ((!mobile && !const {'MC', 'WN', 'WB'}.contains(platform)) ||
        environment.isEmpty || environment.trim() != environment ||
        (installation != null) != mobile || (authority != null) != mobile) {
      throw StateError('Invalid bundle configuration');
    }

    final capabilities = Set<Object>.identity()
      ..add(inputs.device)
      ..add(inputs.views)
      ..add(inputs.actions)
      ..add(inputs.transactions)
      ..add(inputs.hardware);
    if (authority != null) capabilities.add(authority);
    for (final capability in capabilities) {
      if (_claimed[capability] == true) {
        throw StateError('Bundle capability already claimed');
      }
    }
    for (final capability in capabilities) {
      _claimed[capability] = true;
    }

    void checkCurrent() {
      if (!current()) throw StateError('Bundle unavailable');
    }

    PhoneAdmission? phone;
    ActiveDevice? device;
    try {
      checkCurrent();
      if (installation != null) {
        final firebase = installation.firebase;
        checkCurrent();
        if (firebase.platform != platform || firebase.environment != environment) {
          throw StateError('Phone installation mismatch');
        }
        if (inputs.device.platformCode != platform) {
          throw StateError('Device platform mismatch');
        }
        checkCurrent();
        phone = installation.acquire(authority!);
        checkCurrent();
      }
      device = ActiveDevice(
        inputs.device,
        platform,
        phone: phone,
        release: installation?.release,
      );
      checkCurrent();
      final data = ActiveStore(
        editDevice: device,
        projections: inputs.views,
        actions: inputs.actions,
        transactions: inputs.transactions,
      );
      checkCurrent();
      final calls = ActiveCalls(inputs.hardware);
      checkCurrent();
      if (!inputs.hardware.live) throw StateError('Call hardware unavailable');
      checkCurrent();
      if (!device.entryCurrent()) throw StateError('Device unavailable');
      checkCurrent();
      return ActiveBundle._(device, data, calls);
    } catch (_) {
      if (device != null) {
        device.close();
      } else if (phone != null) {
        installation!.release(phone);
      }
      rethrow;
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    try {
      data.cancelAll();
    } finally {
      try {
        calls.stop();
      } finally {
        device.close();
      }
    }
  }
}
