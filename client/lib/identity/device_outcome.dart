import 'dart:typed_data';

import 'package:flutter/widgets.dart' show Widget;

import '../access/controller.dart';
import '../devices/controller.dart' show Action;
import '../installed.dart' show CatalogReceipt;
import 'controller.dart';
import 'device_authority.dart' show PinGrant;
import 'entry_claims.dart';
import 'live_device.dart';

enum DeviceChange { activate, discard }

/// Native mutations use the complete canonical expected image under lock.
/// seal may only retain protected references. The pair buffers are borrowed.
/// spend consumes this exact durable receipt and output once. The native
/// verifier classifies offline attempts without opening an account.
abstract interface class DeviceKeys implements EntryKeyStore {
  String seal(
    EntryImage expected,
    Stage stage,
    List<String> fields, {
    Uint8List? first,
    Uint8List? second,
  });
  EntryImage change(EntryImage expected, DeviceChange operation, Step step);

  /// Compare the canonical image under lock, including the ticket,
  /// installation, revision, exact step, grant, current permission and policy.
  /// Recheck claim.matches(expected.device, expected.step) after all callbacks.
  /// Verify the original durable enrollment receipt, flow, account, generation,
  /// operation and any authenticated refresh connecting it to expected.
  /// In one transaction spend that receipt, clear the step and install the
  /// first session at the same control revision with
  /// expected.device.pinGrant.successor(claim.operation). Never expose the
  /// owner separately or leave a reusable permit after an uncertain commit.
  EntryImage firstSession(
    EntryImage expected,
    RegistrationClaim claim,
    PublishedEntry enrollment,
  );
  bool spend(EntryImage expected, Object receipt);

  /// Check exact image, grant identity and liveness, revision, policy, PIN
  /// gate and offline lease under the same lock that borrows the digits.
  /// This does not consume the control grant, issue a session or extend time.
  Reply classify(EntryImage expected, Uint8List digits, PinGrant grant);
  String reserveTarget(
    EntryImage expected,
    String target,
    int revision,
    Action action,
    String? name,
  );
  String? replacement(EntryImage expected);
  Widget presentation(EntryImage expected);
  void Function() watchReads(EntryImage expected, void Function() stop);
  void fence(DeviceCut cut);
  void resumeCall(EntryImage expected, Duration within);
}

/// Authenticated snapshots change identity with every epoch. A canonical
/// stamp cannot reappear after removal, including across an offline interval.
final class DeviceEpoch {
  DeviceEpoch(
    this.keys,
    this.ticket,
    this.installation,
    this.release,
    this.authorized,
    this.now,
  );
  final DeviceKeys keys;
  final Object ticket, installation;
  final CatalogReceipt release;
  final bool Function() authorized;
  final DateTime Function() now;
  bool _closed = false, _checking = false;
  EntryImage? _last;
  DateTime? _time;
  final _owners = Expando<bool>();
  final _epochs = <(String, String), ({int generation, int epoch, int pin})>{};

  Never _deny() => throw const FormatException();
  void close() {
    _closed = true;
    _last?.device.pinGrant.retire();
    _last = null;
    _epochs.clear();
  }

  void require(Object owner) {
    if (!identical(ticket, owner) || _closed) _deny();
  }

  static bool validFor(
    EntryImage image,
    Object installation,
    CatalogReceipt release,
  ) {
    final d = image.device, grant = release.grant, step = image.step;
    final policy = d.policy;
    final owner = d.owner;
    return d.pinGrant.live &&
        identical(d.installation, installation) &&
        d.platform == grant.platform &&
        d.build == grant.build.split('+').first &&
        d.locale.trim().isNotEmpty &&
        image.canonicalIds &&
        image.canonicalLifetime &&
        entryNumber(image.serial) &&
        entryNumber(d.revision) &&
        (owner == null ||
            owner.valid &&
                entryNumber(owner.epoch) &&
                entryNumber(owner.generation) &&
                entryNumber(owner.pinEpoch) &&
                d.hasDevice) &&
        (!d.read ||
            owner != null && d.lease && d.online && d.gate == Gate.opened) &&
        (d.flow == null ||
            step?.flow == d.flow &&
                (step?.next == Stage.pin ||
                    step?.next == Stage.registered &&
                        (step?.purpose == Purpose.signup ||
                            step?.purpose == Purpose.newOwner))) &&
        (!grant.mandatory || policy.requiredUpgrade) &&
        (grant.maintenance != 'all' || policy.stopAll) &&
        (grant.maintenance != 'login' || policy.stopLogin) &&
        (grant.maintenance != 'registration' &&
                grant.registration != 'closed' ||
            policy.stopRegistration);
  }

  static bool continuous(EntryImage previous, EntryImage next) {
    final a = previous.device, b = next.device;
    if (!next.validLifetimeAfter(previous)) return false;
    if (!identical(a.pinGrant, b.pinGrant))
      return !a.pinGrant.live && b.pinGrant.live;
    return a.revision == b.revision &&
        a.flow == b.flow &&
        a.gate == b.gate &&
        a.online == b.online &&
        a.lease == b.lease &&
        a.type == b.type &&
        a.ring == b.ring &&
        a.hasDevice == b.hasDevice &&
        a.pending == b.pending &&
        a.read == b.read &&
        identical(a.owner, b.owner) &&
        a.policy.stopAll == b.policy.stopAll &&
        a.policy.stopLogin == b.policy.stopLogin &&
        a.policy.stopRegistration == b.policy.stopRegistration &&
        a.policy.requiredUpgrade == b.policy.requiredUpgrade &&
        previous.challenge == next.challenge &&
        previous.binding == next.binding &&
        previous.editRevision == next.editRevision &&
        identical(previous.actor, next.actor) &&
        previous.expires == next.expires &&
        sameStep(previous.step, next.step);
  }

  void _remember(Stamp stamp) {
    if (_owners[stamp] == true) _deny();
    final key = (stamp.account, stamp.device);
    final last = _epochs[key];
    if (last != null &&
        (stamp.generation < last.generation ||
            stamp.generation == last.generation &&
                (stamp.epoch <= last.epoch || stamp.pinEpoch < last.pin)))
      _deny();
    _owners[stamp] = true;
    _epochs[key] = (
      generation: stamp.generation,
      epoch: stamp.epoch,
      pin: stamp.pinEpoch,
    );
  }

  EntryImage read() {
    if (_closed || _checking) _deny();
    _checking = true;
    try {
      if (!authorized() || _closed) _deny();
      final value = keys.read();
      final time = now();
      final previous = _last;
      if (_closed ||
          !time.isUtc ||
          time.isBefore(release.trustedNow) ||
          !time.isBefore(release.expires) ||
          _time != null && time.isBefore(_time!) ||
          !validFor(value, installation, release) ||
          previous != null &&
              !identical(previous, value) &&
              (!continuous(previous, value) ||
                  value.serial <= previous.serial ||
                  value.publicId != previous.publicId ||
                  value.device.revision < previous.device.revision ||
                  value.device.locale != previous.device.locale) ||
          !authorized() ||
          !value.device.pinGrant.live ||
          _closed)
        _deny();
      final stamp = value.device.owner;
      if (stamp != null && !identical(previous?.device.owner, stamp))
        _remember(stamp);
      _last = value;
      _time = time;
      return value;
    } catch (_) {
      close();
      _deny();
    } finally {
      _checking = false;
    }
  }

  bool current(EntryImage expected) {
    try {
      return identical(read(), expected);
    } catch (_) {
      return false;
    }
  }
}
