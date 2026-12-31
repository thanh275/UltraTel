import 'dart:typed_data' show Uint8List;

import 'package:flutter/widgets.dart' show Widget;

import '../access/controller.dart' show Reply, Stamp, Gate;
import '../chat_installation.dart' show EntryBinding;
import '../devices/controller.dart' show Action;
import '../runtime.dart' show SessionProof;
import 'controller.dart' show Bootstrap, Purpose, Stage, Step;
import 'device_authority.dart'
    show DeviceAuthority, DeviceLease, PinGrant, PinState;
import 'entry_device.dart' show EntryLease;
import 'phone_admission.dart' show PhoneAdmission;

final class ActiveDevice extends EntryBinding implements DeviceAuthority {
  final DeviceLease _lease;
  final DeviceAuthority _cleanup;
  final PhoneAdmission? _phone;
  final void Function(PhoneAdmission)? _release;
  bool _closed = false;

  ActiveDevice._(this._lease, this._cleanup, this._phone, this._release);

  /// Supply PhoneInstallation.release with its admission on mobile platforms.
  /// If construction fails, the caller owns cleanup of the unacquired phone.
  factory ActiveDevice(
    DeviceAuthority source,
    String expectedPlatform, {
    PhoneAdmission? phone,
    void Function(PhoneAdmission)? release,
  }) {
    final mobile = const {'IP', 'AN', 'PA', 'TA'}.contains(expectedPlatform);
    if ((phone != null) != mobile || (release != null) != mobile) {
      throw StateError('Invalid phone installation');
    }
    try {
      return ActiveDevice._(
        DeviceLease(source, expectedPlatform),
        source,
        phone,
        release,
      );
    } catch (_) {
      throw StateError('Device authority unavailable');
    }
  }

  @override
  bool entryCurrent() => !_closed && _lease.live && !_closed;

  DeviceAuthority get _source {
    if (_closed) throw StateError('Device authority unavailable');
    final source = _lease.source;
    if (_closed) throw StateError('Device authority unavailable');
    return source;
  }

  T _guard<T>(T Function(DeviceAuthority) operation) {
    try {
      final result = operation(_source);
      if (!entryCurrent()) {
        if (result is EntryLease) result.release();
        throw const FormatException();
      }
      return result;
    } catch (_) {
      throw const FormatException();
    }
  }

  Future<T> _guardAsync<T>(Future<T> Function(DeviceAuthority) operation) async {
    try {
      final result = await operation(_source);
      if (!entryCurrent()) throw const FormatException();
      return result;
    } catch (_) {
      throw const FormatException();
    }
  }

  void _clean(void Function() operation) {
    try {
      operation();
    } catch (_) {
      throw const FormatException();
    }
  }

  @override
  String get platformCode => _lease.platformCode;

  @override
  String get buildVersion => _lease.buildVersion;

  @override
  String get localeCode => _lease.localeCode;

  @override
  Future<Bootstrap> localPolicy() => _guardAsync((d) => d.localPolicy());

  @override
  Step? resolveEntryStep(String flow) => _guard((d) => d.resolveEntryStep(flow));

  @override
  void discardPendingQR(Step step) => _clean(() => _cleanup.discardPendingQR(step));

  @override
  EntryLease reserveEntry(
    String op,
    Purpose purpose, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  }) => _guard((d) => d.reserveEntry(
        op,
        purpose,
        step: step,
        ref: ref,
        actor: actor,
        challenge: challenge,
        binding: binding,
        accept: accept,
      ));

  @override
  PinState pinState() => _guard((d) => d.pinState());

  @override
  int get controlRevision => _guard((d) => d.controlRevision);

  @override
  String? get currentFlow => _guard((d) => d.currentFlow);

  @override
  EntryLease takeOnlineProof(Uint8List digits, int revision, String? flow) =>
      _guard((d) => d.takeOnlineProof(digits, revision, flow));

  @override
  EntryLease takeRefresh() => _guard((d) => d.takeRefresh());

  @override
  Stamp? issuedStamp() => _guard((d) => d.issuedStamp());

  @override
  String? sealedReference() => _guard((d) => d.sealedReference());

  @override
  Duration remaining(int serverTime, int until) =>
      _guard((d) => d.remaining(serverTime, until));

  @override
  Reply localCheck(Uint8List digits, PinGrant expected) =>
      _guard((d) => d.localCheck(digits, expected));

  @override
  String reserveDeviceAction(
    Stamp stamp,
    String target,
    int expected,
    Action action,
    String? name,
  ) => _guard((d) => d.reserveDeviceAction(stamp, target, expected, action, name));

  @override
  SessionProof? signDevice(
    Stamp stamp,
    String method,
    Uri url,
    String? body,
    String? key,
  ) => _guard((d) => d.signDevice(stamp, method, url, body, key));

  @override
  void Function() watchDevice(Stamp stamp, void Function() revoked) {
    void Function() detach;
    try {
      detach = _source.watchDevice(stamp, revoked);
    } catch (_) {
      _clean(revoked);
      return () {};
    }
    if (!entryCurrent()) _clean(revoked);
    return detach;
  }

  @override
  bool mayRead(Stamp stamp) => _guard((d) => d.mayRead(stamp));

  @override
  Future<Stamp?> takeRegistration(String flow) =>
      _guardAsync((d) => d.takeRegistration(flow));

  @override
  bool mayType({required bool offline}) => _guard((d) => d.mayType(offline: offline));

  @override
  bool mayRing() => _guard((d) => d.mayRing());

  @override
  bool currentControl(int revision, Gate next) =>
      _guard((d) => d.currentControl(revision, next));

  @override
  void cover() => _clean(_cleanup.cover);

  @override
  void invalidateReads() => _clean(_cleanup.invalidateReads);

  @override
  void discardContent() => _clean(_cleanup.discardContent);

  @override
  void stopCall() => _clean(_cleanup.stopCall);

  @override
  void reconnectCallFor(Duration limit) => _guard<void>((d) => d.reconnectCallFor(limit));

  @override
  Future<void> preserveRestart(String ref) =>
      _guardAsync<void>((d) => d.preserveRestart(ref));

  @override
  bool get restartPending => _guard((d) => d.restartPending);

  @override
  Future<Stamp?> reconcileRestart() => _guardAsync((d) => d.reconcileRestart());

  @override
  bool get online => _guard((d) => d.online);

  @override
  bool get currentLease => _guard((d) => d.currentLease);

  @override
  bool get hasDevice => _guard((d) => d.hasDevice);

  @override
  String? get boundNumber => _guard((d) => d.boundNumber);

  @override
  Future<String> bind(Stage step, List<String> fields) =>
      _guardAsync((d) => d.bind(step, fields));

  @override
  Future<void> bindLogin(Step step) => _guardAsync<void>((d) => d.bindLogin(step));

  @override
  Future<String> storePair(Uint8List first, Uint8List second) =>
      _guardAsync((d) => d.storePair(first, second));

  @override
  Widget? loginQr() => _guard((d) => d.loginQr());

  @override
  void invalidateInput() => _clean(_cleanup.invalidateInput);

  Future<T> _withPhone<T>(Future<T> Function(PhoneAdmission) operation) async {
    final phone = _phone;
    if (phone == null || !entryCurrent()) throw const FormatException();
    try {
      final result = await operation(phone);
      if (!entryCurrent() || !identical(phone, _phone)) {
        throw const FormatException();
      }
      return result;
    } catch (_) {
      throw const FormatException();
    }
  }

  @override
  Future<void> startPhone(Step step, String challenge) =>
      _withPhone<void>((phone) => phone.startPhone(step, challenge));

  @override
  Future<({String ref, String challenge})> usePhone(Step step, String input) =>
      _withPhone((phone) => phone.usePhone(step, input));

  @override
  void cancelPhone(String flow) => _clean(() => _phone?.cancelPhone(flow));

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    try {
      final phone = _phone;
      if (phone != null) _clean(() => _release!(phone));
    } finally {
      _clean(_lease.close);
    }
  }
}
