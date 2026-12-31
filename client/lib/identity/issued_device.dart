import 'dart:convert';
import 'dart:typed_data';

import '../access/controller.dart';
import '../devices/controller.dart' show Action;
import '../devices/wire.dart' show encodeDeviceAction;
import '../restart/controller.dart' show RestartController;
import '../runtime.dart' show SessionProof;
import 'controller.dart';
import 'device_outcome.dart';
import 'entry_claims.dart';
import 'entry_strings.dart';
import 'issued_entry.dart';
import 'issued_phone.dart';
import 'live_device.dart';

/// Project only these two methods from the single transaction issuer.
/// The signer consumes an authenticated one-use proof for the current
/// installation, lease, environment, endpoint, action and exact body.
typedef DeviceSigningPort = ({
  ({Object lease, Stamp stamp, DateTime utc})? Function(Object) owner,
  SessionProof? Function(
    Object,
    Object,
    ({Stamp stamp, String method, Uri uri, String? body, String? key}),
  )
  sign,
});

/// Shared by the LiveDevice, EntryDevice and SMS authority of this ticket.
/// The store signer is the same session signer used by the transaction port.
final class IssuedDevice {
  IssuedDevice(
    this.epoch,
    EntryVocabulary vocabulary,
    this.transactions,
    SmsVault? sms,
    this._restart,
  ) {
    entries = IssuedEntry(
      cuts: _cuts,
      ticket: epoch.ticket,
      origin: epoch.release.origin,
      store: epoch.keys,
      vocabulary: vocabulary,
      read: epoch.read,
      now: epoch.now,
    );
    phone = sms == null ? null : IssuedPhone(epoch, entries, sms);
  }

  final DeviceEpoch epoch;
  final DeviceSigningPort transactions;
  final RestartController Function() _restart;
  late final IssuedEntry entries;
  late final IssuedPhone? phone;
  final _cuts = <DeviceCut>{};
  bool _closed = false, _busy = false;
  int _reads = 0, _inputs = 0;
  ({EntryImage image, Uri uri, String body, String key})? _pending;
  Never _deny() => throw const FormatException();
  bool _liveTurn(int reads, int inputs) =>
      !_closed && _cuts.isEmpty && _reads == reads && _inputs == inputs;

  EntryImage _read(Object ticket) {
    final reads = _reads, inputs = _inputs;
    if (!_liveTurn(reads, inputs)) _deny();
    epoch.require(ticket);
    if (!_liveTurn(reads, inputs)) _deny();
    final image = epoch.read();
    if (!_liveTurn(reads, inputs)) _deny();
    return image;
  }

  T _one<T>(Object ticket, T Function(EntryImage) action) {
    final reads = _reads, inputs = _inputs;
    if (_busy || !_liveTurn(reads, inputs)) _deny();
    _busy = true;
    try {
      final image = _read(ticket);
      if (!_liveTurn(reads, inputs)) _deny();
      final result = action(image);
      if (!_liveTurn(reads, inputs)) _deny();
      return result;
    } finally {
      _busy = false;
    }
  }

  String _seal(
    Object ticket,
    Stage stage,
    List<String> input, {
    Uint8List? first,
    Uint8List? second,
  }) => _one(ticket, (image) {
    final fields = List<String>.unmodifiable(input);
    final policy = image.device.policy;
    if (!image.device.online ||
        image.device.pending ||
        policy.stopAll ||
        policy.requiredUpgrade ||
        !epoch.current(image))
      _deny();
    if (stage == Stage.pair) {
      if (first == null ||
          second == null ||
          first.length != 6 ||
          second.length != 6 ||
          image.step?.next != Stage.pair ||
          !registration(image.step?.purpose) ||
          policy.stopRegistration ||
          fields.isNotEmpty)
        _deny();
      var differs = false;
      for (var i = 0; i < 6; i++) {
        if (first[i] > 9 || second[i] > 9) _deny();
        differs = differs || first[i] != second[i];
      }
      if (!differs) _deny();
    } else if (first != null ||
        second != null ||
        !entryInput(image, stage, fields)) {
      _deny();
    }
    final ref = epoch.keys.seal(
      image,
      stage,
      fields,
      first: first,
      second: second,
    );
    if (ref.trim().isEmpty ||
        ref != ref.trim() ||
        fields.contains(ref) ||
        ref == image.step?.flow ||
        ref == image.challenge ||
        !epoch.current(image))
      _deny();
    return ref;
  });

  void _change(Object ticket, Step step, DeviceChange change) =>
      _one(ticket, (before) {
        if (!sameStep(before.step, step) || !before.device.online) _deny();
        if (change == DeviceChange.activate) {
          if (step.next != Stage.pin ||
              before.device.policy.stopLogin ||
              !const {Purpose.login, Purpose.link}.contains(step.purpose))
            _deny();
        } else if (change != DeviceChange.discard ||
            step.next != Stage.qr ||
            step.purpose != Purpose.link)
          _deny();
        final after = epoch.keys.change(before, change, step);
        if (!epoch.current(after) ||
            identical(before, after) ||
            after.device.owner != null ||
            after.device.read)
          _deny();
        if (change == DeviceChange.activate) {
          if (!sameStep(step, after.step) ||
              after.device.flow != step.flow ||
              after.device.gate != Gate.pin ||
              !after.device.type)
            _deny();
        } else if (after.step != null ||
            after.binding != null ||
            after.device.flow != null) {
          _deny();
        }
      });

  PublishedEntry _access(EntryImage image, String state) {
    final output = entries.take(
      state == 'timed' ? EntryOutput.timing : EntryOutput.access,
    );
    if (output == null ||
        !identical(output.image, image) ||
        output.state != state ||
        !epoch.keys.spend(image, output.receipt) ||
        !epoch.current(image))
      _deny();
    return output;
  }

  Stamp? _register(Object ticket, RegistrationClaim claim) {
    final reads = _reads, inputs = _inputs;
    if (_busy || _closed || !claim.held) return null;
    return _one<Stamp?>(ticket, (image) {
      bool ready() =>
          image.liveStep(epoch.now()) &&
          !_closed &&
          reads == _reads &&
          inputs == _inputs &&
          claim.matches(image.device, image.step);
      // Take only once the complete PIN authority and registered step have
      // survived a fresh protected read. An early request leaves output alone.
      if (!ready() || !epoch.current(image) || !ready()) return null;
      final enrollment = entries.take(EntryOutput.enrollment);
      if (enrollment == null) return null;
      final registered = enrollment.image;
      final account = enrollment.account, generation = enrollment.generation;
      if (!enrollment.enrolls(image, claim, epoch.now()) || !ready()) _deny();

      // The normal UI renews control before foreground and enrollment.
      // Require the actual committed refresh and its exact successor. Merely
      // recreating the registered step under a different grant is insufficient.
      if (!identical(image, registered)) {
        final refresh = entries.take(EntryOutput.renewal);
        final at = epoch.now();
        if (refresh == null ||
            refresh.command != 'refreshLocked' ||
            refresh.state != 'pin' ||
            !refresh.prior.carries(registered, at) ||
            !image.carries(registered, at) ||
            !image.retains(refresh.prior, at) ||
            !identical(refresh.image, image) ||
            image.device.revision != refresh.prior.device.revision + 1 ||
            !image.device.pinGrant.follows(
              refresh.prior.device.pinGrant,
              refresh.operation,
            ))
          _deny();
      }
      if (!epoch.current(image) || !ready()) _deny();
      // This is the sole durable spend. Never split it into spend + change.
      final after = epoch.keys.firstSession(image, claim, enrollment);
      final owner = after.device.owner;
      if (owner == null ||
          owner.account != account ||
          owner.generation != generation ||
          identical(image, after) ||
          after.step != null ||
          after.publicId != image.publicId ||
          after.serial <= image.serial ||
          !epoch.current(after) ||
          !readable(after, owner) ||
          !claim.completed(after.device, owner) ||
          _closed ||
          reads != _reads ||
          inputs != _inputs)
        _deny();
      return owner;
    });
  }

  String _reserveAction(
    Object ticket,
    Stamp stamp,
    String target,
    int revision,
    Action action,
    String? name,
  ) => _one(ticket, (image) {
    final turn = _reads, input = _inputs;
    bool held() => _liveTurn(turn, input) && _pending == null;
    bool authorized() =>
        held() &&
        readable(image, stamp) &&
        held() &&
        epoch.current(image) &&
        held();
    if (!authorized()) _deny();
    final key = epoch.keys.reserveTarget(image, target, revision, action, name);
    if (!authorized()) _deny();
    final body = jsonEncode(
      encodeDeviceAction(key, target, revision, action, name),
    );
    final uri = epoch.release.origin.replace(
      path: '/v1/devices/$target/actions',
    );
    if (!authorized()) _deny();
    _pending = (image: image, uri: uri, key: key, body: body);
    return key;
  });

  SessionProof? _sign(
    Object ticket,
    Stamp stamp,
    String method,
    Uri uri,
    String? body,
    String? key,
  ) => _one(ticket, (image) {
    final turn = _reads, input = _inputs, action = _pending;
    final origin = epoch.release.origin;
    if (method == 'GET') {
      if (uri.toString() != origin.replace(path: '/v1/devices').toString() ||
          key != null ||
          body != null)
        _deny();
    } else {
      _pending = null;
      if (method != 'POST' ||
          action == null ||
          !identical(image, action.image) ||
          key != action.key ||
          body != action.body ||
          uri.toString() != action.uri.toString())
        _deny();
    }
    bool held() => _liveTurn(turn, input);
    bool valid() =>
        held() &&
        readable(image, stamp) &&
        held() &&
        epoch.current(image) &&
        held();
    if (!valid()) _deny();
    final owner = transactions.owner(ticket);
    if (owner == null || !identical(stamp, owner.stamp) || !valid()) _deny();
    final result = transactions.sign(ticket, owner.lease, (
      stamp: stamp,
      method: method,
      uri: uri,
      body: body,
      key: key,
    ));
    if (result == null ||
        !identical(stamp, result.stamp) ||
        result.origin.toString() != origin.toString())
      _deny();
    var checking = false, lost = false;
    bool current() {
      if (lost || checking) {
        lost = true;
        return false;
      }
      checking = true;
      try {
        if (!valid() || !result.current() || !valid()) lost = true;
        return !lost;
      } catch (_) {
        lost = true;
        return false;
      } finally {
        checking = false;
      }
    }

    if (!current()) _deny();
    return (
      stamp: stamp,
      origin: origin,
      bearer: result.bearer,
      proof: result.proof,
      current: current,
    );
  });

  // Cut callbacks may signal another loss. Collect each distinct loss once
  // while keeping admission closed for the entire synchronous drain.
  final _queued = <DeviceCut>[];
  bool _draining = false;
  void _queue(DeviceCut cut) {
    if (_closed || !_cuts.add(cut)) return;
    if (cut == DeviceCut.cover ||
        cut == DeviceCut.reads ||
        cut == DeviceCut.terminal) {
      ++_reads;
      _pending = null;
    }
    if (cut == DeviceCut.input || cut == DeviceCut.terminal) {
      ++_inputs;
      _pending = null;
    }
    if (cut == DeviceCut.terminal) _closed = true;
    _queued.add(cut);
  }

  void _cut(Object owner, DeviceCut cut) {
    if (_closed) return;
    if (!identical(owner, epoch.ticket)) _deny();
    _queue(cut);
    if (_draining) return;
    _draining = true;
    var failed = false;
    try {
      // _cuts is never pruned during the loop. At most one turn per enum.
      for (var i = 0; i < _queued.length; i++) {
        final item = _queued[i];
        try {
          try {
            if (item == DeviceCut.terminal) {
              try {
                epoch.close();
              } finally {
                try {
                  entries.close();
                } finally {
                  phone?.close();
                }
              }
            } else if (item == DeviceCut.input || item == DeviceCut.reads) {
              try {
                entries.invalidate(preserveOutput: item == DeviceCut.reads);
              } finally {
                phone?.invalidate();
              }
            }
          } finally {
            epoch.keys.fence(item);
          }
        } catch (_) {
          failed = true;
          _queue(DeviceCut.terminal);
        }
      }
    } finally {
      _queued.clear();
      _cuts.clear();
      _draining = false;
    }
    if (failed) _deny();
  }

  void close() => _cut(epoch.ticket, DeviceCut.terminal);

  DevicePrimitives get primitives => (
    snapshot: (ticket) => _read(ticket).device,
    step: (ticket, flow) {
      final image = _read(ticket);
      return image.step?.flow == flow &&
              image.liveStep(epoch.now()) &&
              image.device.pinGrant.live &&
              !_closed
          ? image.step
          : null;
    },
    discardQr: (t, s) => _change(t, s, DeviceChange.discard),
    sealInput: (t, s, f) => _seal(t, s, f),
    pair: (t, a, b) => _seal(t, Stage.pair, const [], first: a, second: b),
    activateLogin: (t, s) => _change(t, s, DeviceChange.activate),
    renderLogin: (ticket) => _one(ticket, (image) {
      if (image.step?.next != Stage.qr ||
          image.binding == null ||
          !image.liveStep(epoch.now()) ||
          !const {'MC', 'WN', 'WB'}.contains(image.device.platform))
        return null;
      final widget = epoch.keys.presentation(image);
      return epoch.current(image) &&
              image.liveStep(epoch.now()) &&
              image.device.pinGrant.live
          ? widget
          : null;
    }),
    maskedNumber: (ticket) => _one(ticket, (image) {
      if (!const {Gate.timed, Gate.remote}.contains(image.device.gate))
        return null;
      final ref = epoch.keys.replacement(image);
      return ref != null && ref.trim().isNotEmpty && epoch.current(image)
          ? ref
          : null;
    }),
    offline: (ticket, digits, revision, expected) => _one(ticket, (image) {
      final d = image.device, turn = _reads;
      if (!identical(d.pinGrant, expected) ||
          !expected.live ||
          d.gate != Gate.pin ||
          d.read ||
          d.owner != null ||
          d.flow != null && d.policy.stopLogin ||
          d.online ||
          !d.lease ||
          !d.type ||
          d.pending ||
          d.revision != revision ||
          d.policy.stopAll ||
          d.policy.requiredUpgrade ||
          digits.length != 6 ||
          digits.any((n) => n > 9))
        _deny();
      if (!epoch.current(image) || turn != _reads || !expected.live) _deny();
      final reply = epoch.keys.classify(image, digits, expected);
      if (!epoch.current(image) ||
          turn != _reads ||
          !expected.live ||
          reply.stamp != null ||
          reply.answer == Answer.open)
        _deny();
      return reply;
    }),
    deadline: (ticket, server, until) => _one(ticket, (image) {
      final evidence = _access(image, 'timed');
      if (server != evidence.serverTime ||
          until != evidence.lockedUntil ||
          until <= server ||
          evidence.deadline == null)
        _deny();
      if (!epoch.current(image)) _deny();
      final at = epoch.now();
      if (!liveDeadline(evidence.deadline, at) || !image.device.pinGrant.live)
        _deny();
      final result = evidence.deadline!.difference(at);
      return result;
    }),
    consumeStamp: (ticket) => _one(ticket, (image) {
      final owner = _access(image, 'open').opened;
      if (!readable(image, owner)) _deny();
      return owner;
    }),
    consumeRestart: (ticket) =>
        _one(ticket, (image) => _access(image, 'start_over').restart),
    registration: (ticket, claim) async => _register(ticket, claim),
    preserve: (ticket, ref) async {
      final image = _read(ticket);
      if (ref.isEmpty || image.device.pending || image.device.read) _deny();
      await _restart().preserveRestart(ref);
      if (!_read(ticket).device.pending) _deny();
    },
    reconcile: (ticket) async {
      final image = _read(ticket);
      if (!image.device.online || !image.device.pending) return null;
      final stamp = await _restart().reconcileRestart();
      return readable(_read(ticket), stamp) ? stamp : null;
    },
    reserveAction: _reserveAction,
    signAction: _sign,
    observe: (ticket, stamp, revoked) {
      final turn = _reads;
      final image = _read(ticket);
      if (!readable(image, stamp)) _deny();
      final stop = epoch.keys.watchReads(image, revoked);
      if (!epoch.current(image) || turn != _reads) {
        stop();
        _deny();
      }
      return stop;
    },
    cut: _cut,
    reconnect: (ticket, limit) => _one(ticket, (image) {
      // Network loss initiates this bounded recovery window. The platform
      // may resume only an existing call under its original grant.
      if (image.device.pending ||
          image.device.policy.requiredUpgrade ||
          image.device.policy.stopAll ||
          const {
            Gate.remote,
            Gate.revoked,
            Gate.blank,
          }.contains(image.device.gate) ||
          limit <= Duration.zero ||
          limit > const Duration(seconds: 30))
        _deny();
      epoch.keys.resumeCall(image, limit);
      if (!epoch.current(image)) _deny();
    }),
  );
}
