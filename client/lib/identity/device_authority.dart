import 'dart:typed_data' show Uint8List;

import 'package:flutter/widgets.dart' show Widget;

import '../access/controller.dart' show Reply, Stamp, Gate;
import '../devices/controller.dart' show Action;
import '../runtime.dart' show SessionProof;
import 'controller.dart' show Bootstrap, Purpose, Stage, Step;
import 'entry_device.dart' show EntryLease;

/// The provider shares one witness for a continuous PIN authority. Retire it
/// synchronously before changing any input, flow, policy, mode or lease,
/// including a replacement with the same visible values. Never revive it.
/// Only the atomic authenticated commit installs a successor for its exact key.
/// These reads are local, so a final guard cannot run another observer.
final class PinGrant {
  final Object _id = Object();
  final Object? _prior;
  final String? _key;
  bool _live = true;

  PinGrant() : _prior = null, _key = null;
  PinGrant._(this._prior, this._key);

  bool get live => _live;

  void retire() => _live = false;

  PinGrant successor(String operation) {
    if (!_live || operation.isEmpty) throw const FormatException();
    retire();
    return PinGrant._(_id, operation);
  }

  bool follows(PinGrant old, String key) =>
      _live && !old._live && identical(_prior, old._id) && _key == key;
}

typedef PinState = ({
  PinGrant grant,
  bool online,
  bool lease,
  bool typing,
  bool read,
  bool pending,
  int revision,
  Gate gate,
  Stamp? owner,
  String? flow,
});

/// Externally provisioned native authority for one EntryBinding.
/// Native must authenticate the device, actor, policy, flow, stage and input
/// ownership at reservation and commit. Bind every resolved field and decision
/// to the signature. Reject stale revisions with an atomic one-shot CAS and
/// never replay an ambiguous operation. Unsupported platforms fail closed.
///
/// Consume borrowed digits synchronously without retaining or copying them.
/// Only sealed one-use references may survive. The caller owns each returned
/// lease until ownership transfers to EntryDevice. Invalidation must revoke
/// outstanding input and leases synchronously, including during callbacks.
abstract interface class DeviceAuthority {
  String get platformCode;
  String get buildVersion;
  String get localeCode;
  bool entryCurrent();
  Future<Bootstrap> localPolicy();
  Step? resolveEntryStep(String flow);
  void discardPendingQR(Step step);
  EntryLease reserveEntry(
    String op,
    Purpose purpose, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  });

  PinState pinState();
  int get controlRevision;
  String? get currentFlow;
  EntryLease takeOnlineProof(Uint8List digits, int revision, String? flow);
  EntryLease takeRefresh();
  Stamp? issuedStamp();
  String? sealedReference();
  Duration remaining(int serverTime, int until);
  Reply localCheck(Uint8List digits, PinGrant expected);

  String reserveDeviceAction(
    Stamp stamp,
    String target,
    int expected,
    Action action,
    String? name,
  );
  SessionProof? signDevice(
    Stamp stamp,
    String method,
    Uri url,
    String? body,
    String? key,
  );
  void Function() watchDevice(Stamp stamp, void Function() revoked);

  bool mayRead(Stamp stamp);
  Future<Stamp?> takeRegistration(String flow);
  bool mayType({required bool offline});
  bool mayRing();
  bool currentControl(int revision, Gate next);
  void cover();
  void invalidateReads();
  void discardContent();
  void stopCall();
  void reconnectCallFor(Duration limit);
  Future<void> preserveRestart(String ref);
  bool get restartPending;
  Future<Stamp?> reconcileRestart();

  bool get online;
  bool get currentLease;
  bool get hasDevice;
  String? get boundNumber;
  Future<String> bind(Stage step, List<String> fields);
  Future<void> bindLogin(Step step);
  Future<String> storePair(Uint8List first, Uint8List second);
  Widget? loginQr();
  void invalidateInput();
  void close();
}

/// Exclusive lifetime ownership of a native authority, including before login.
/// Claim identity before invoking native code and never release the claim.
final class DeviceLease {
  static final _claimed = Expando<bool>();
  static const _platforms = {'IP', 'AN', 'TA', 'PA', 'MC', 'WN', 'WB'};

  final DeviceAuthority _source;
  final String platformCode;
  final String buildVersion;
  final String localeCode;
  bool _closed = false;
  bool _stale = false;
  bool _checking = false;

  DeviceLease._(
    this._source,
    this.platformCode,
    this.buildVersion,
    this.localeCode,
  );

  factory DeviceLease(DeviceAuthority source, String expectedPlatform) {
    if (_claimed[source] == true) {
      throw StateError('Device authority already claimed');
    }
    _claimed[source] = true;
    try {
      if (!_platforms.contains(expectedPlatform) ||
          source.platformCode != expectedPlatform) {
        throw StateError('Unsupported or mismatched platform');
      }
      final build = source.buildVersion;
      final locale = source.localeCode;
      if (build.isEmpty || build.trim() != build ||
          locale.isEmpty || locale.trim() != locale) {
        throw StateError('Invalid build or locale');
      }
      final lease = DeviceLease._(source, expectedPlatform, build, locale);
      if (!lease.live) throw StateError('Stale device authority');
      return lease;
    } catch (_) {
      source.close();
      rethrow;
    }
  }

  bool get live {
    if (_closed || _stale || _checking) return false;
    _checking = true;
    try {
      if (_source.platformCode != platformCode ||
          _closed || _source.buildVersion != buildVersion ||
          _closed || _source.localeCode != localeCode ||
          _closed || !_source.entryCurrent()) {
        _stale = true;
      }
      return !_closed && !_stale;
    } catch (_) {
      _stale = true;
      return false;
    } finally {
      _checking = false;
    }
  }

  DeviceAuthority get source {
    if (!live) throw StateError('Device authority unavailable');
    return _source;
  }

  /// Revocation cleanup remains available after entry ownership is lost.
  void invalidateInput() {
    if (!_closed) _source.invalidateInput();
  }

  /// Revoke access before native teardown, even when stale or reentered.
  void close() {
    if (_closed) return;
    _closed = true;
    _source.close();
  }
}
