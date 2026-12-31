import 'dart:typed_data';

import '../access/controller.dart' show Stamp;
import 'controller.dart' show Purpose, Stage, Step;
import 'entry_device.dart';
import 'entry_encode.dart';
import 'entry_sign.dart';

typedef EntryCommand = ({
  String op,
  Purpose? purpose,
  Step? step,
  String? ref,
  Stamp? actor,
  String? challenge,
  String? binding,
  bool? accept,
  int? revision,
  String? flow,
});

typedef EntryReservation = ({String key, Map<String, Object> fields});

/// The paired authority must claim the handle before any allocation, resolve
/// one-use inputs under its authenticated step and keep uncertain writes
/// durable across release. PIN bytes are borrowed only during reserve.
/// sign consumes the exact command and payload. commit authenticates the
/// receipt and atomically persists the transition at the expected revision.
/// Consumption disables reuse but preserves proof.current for this lease
/// through successful commit. Releasing a handle must keep any journal entry.
typedef EntryPrimitives = ({
  EntryReservation Function(Object, Object, EntryCommand, Uint8List?) reserve,
  bool Function(Object, Object) live,
  String Function(bool) decisionValue,
  EntryProof Function(Object, Object, String, Uri, String, String) sign,
  void Function() Function(Object, Object, void Function()) watch,
  bool Function(Object, Object, Map<String, Object>) commit,
  void Function(Object, Object) release,
});

final class LiveEntry {
  LiveEntry(this.ticket, this._origin, this._current, this._native);
  final Object ticket;
  final Uri _origin;
  final bool Function() _current;
  final EntryPrimitives _native;
  void Function()? _revoke;
  bool _taking = false;
  int _turn = 0;

  Never _deny() => throw const FormatException();

  void invalidate() {
    ++_turn;
    _revoke?.call();
  }

  EntryLease reserveEntry(
    String op,
    Purpose purpose, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  }) {
    if (step != null && (step.flow.isEmpty || step.purpose != purpose) ||
        ref == '' ||
        actor != null && !actor.valid ||
        (op == 'beginEdit' || op == 'approveQR') != (actor != null) ||
        op != 'approveQR' && (binding != null || accept != null) ||
        op != 'claimQR' && op != 'approveQR' && challenge != null)
      _deny();
    final registering =
        purpose == Purpose.signup || purpose == Purpose.newOwner;
    final edit = const {
      Purpose.phone,
      Purpose.email,
      Purpose.openPin,
      Purpose.erasePin,
    }.contains(purpose);
    final otp = switch (step?.next) {
      Stage.sms => registering || purpose == Purpose.phone,
      Stage.email =>
        registering ||
            purpose == Purpose.login ||
            edit && purpose != Purpose.phone,
      _ => false,
    };
    final allowed = switch (op) {
      'startAuth' => step == null && (purpose == Purpose.login || registering),
      'beginEdit' => step == null && edit,
      'sendOTP' =>
        otp && (ref == null || registering && step?.next == Stage.email),
      'checkOTP' => otp,
      'createQR' => step == null && purpose == Purpose.link,
      'claimQR' =>
        purpose == Purpose.link &&
            step?.next == Stage.qr &&
            challenge == step?.flow,
      'approveQR' =>
        step == null &&
            purpose == Purpose.link &&
            ref == null &&
            challenge != null &&
            challenge.isNotEmpty &&
            binding != null &&
            binding.isNotEmpty &&
            accept != null,
      'profile' => registering && step?.next == Stage.profile,
      'register' => registering && step?.next == Stage.pair,
      'approval' => registering && step?.next == Stage.approval,
      'changeIdentity' => edit && step?.next == Stage.edit,
      'cancelAuth' =>
        step != null &&
            step.flow == ref &&
            (otp ||
                registering &&
                    const {
                      Stage.profile,
                      Stage.pair,
                      Stage.approval,
                    }.contains(step.next) ||
                step.next == Stage.edit && edit ||
                step.next == Stage.pin &&
                    (purpose == Purpose.login || purpose == Purpose.link)),
      _ => false,
    };
    if (!allowed || ref == null && op != 'sendOTP' && op != 'approveQR')
      _deny();
    return _take((
      op: op,
      purpose: purpose,
      step: step,
      ref: ref,
      actor: actor,
      challenge: challenge,
      binding: binding,
      accept: accept,
      revision: null,
      flow: step?.flow,
    ), null);
  }

  EntryLease takeOnlineProof(Uint8List digits, int revision, String? flow) {
    if (digits.length != 6 ||
        digits.any((d) => d > 9) ||
        revision <= 0 ||
        flow == '')
      _deny();
    return _take((
      op: 'unlock',
      purpose: null,
      step: null,
      ref: null,
      actor: null,
      challenge: null,
      binding: null,
      accept: null,
      revision: revision,
      flow: flow,
    ), digits);
  }

  EntryLease takeRefresh() => _take((
    op: 'refreshLocked',
    purpose: null,
    step: null,
    ref: null,
    actor: null,
    challenge: null,
    binding: null,
    accept: null,
    revision: null,
    flow: null,
  ), null);

  void _match(EntryCommand command, Map<String, Object> fields) {
    final purpose = switch (command.purpose) {
      Purpose.login => 'login',
      Purpose.signup => 'signup',
      Purpose.newOwner => 'new_owner',
      Purpose.phone => 'change_phone',
      Purpose.email => 'change_email',
      Purpose.openPin => 'change_open',
      Purpose.erasePin => 'change_erase',
      _ => null,
    };
    if (fields.containsKey('purpose') && fields['purpose'] != purpose ||
        fields.containsKey('flow_id') && fields['flow_id'] != command.flow ||
        fields.containsKey('channel') &&
            fields['channel'] != command.step?.next.name ||
        command.op == 'sendOTP' && fields['destination_ref'] != command.ref ||
        command.challenge != null &&
            fields['challenge_id'] != command.challenge ||
        command.op == 'approveQR' &&
            (fields['binding'] != command.binding ||
                fields['decision'] != _native.decisionValue(command.accept!)) ||
        command.op == 'unlock' &&
            (fields['revision'] != command.revision ||
                fields['flow_id'] != command.flow))
      _deny();
  }

  EntryLease _take(EntryCommand command, Uint8List? digits) {
    if (_taking || _revoke != null) _deny();
    _taking = true;
    final turn = _turn;
    final handle = Object();
    final op = command.op;
    final local = op == 'profile' || op == 'approval';
    var attempted = false, released = false, checked = false;
    var drained = false, lost = false;
    var inFlight = 0;
    var watched = false, signing = false, committing = false;
    var checkingProof = false, published = false;
    bool Function()? signedCurrent;
    void Function()? detach, pendingDetach;
    void Function()? notify;
    bool owns() => !released && !lost && _turn == turn;

    void drain() {
      if (drained || inFlight != 0 || !released && pendingDetach == null)
        return;
      final remove = pendingDetach ?? detach;
      pendingDetach = null;
      detach = null;
      notify = null;
      // Removal itself can revoke or release. Retain the reservation until
      // that callback has unwound, then honor any release it requested.
      ++inFlight;
      try {
        remove?.call();
      } catch (_) {
        lost = true;
        rethrow;
      } finally {
        --inFlight;
        if (released) {
          drained = true;
          try {
            if (attempted) _native.release(ticket, handle);
          } finally {
            _revoke = null;
          }
        }
      }
    }

    // Revocation can arrive outside any native call. Its subscriber may
    // unsubscribe, release or invalidate again before returning. Even after
    // ownership is lost, keep the handle fenced for that entire stack.
    T during<T>(T Function() action) {
      ++inFlight;
      try {
        return action();
      } finally {
        --inFlight;
        drain();
      }
    }

    void unwatch() {
      if (released || detach == null) return;
      // EntryDevice samples lease.current once more after normal teardown.
      // Only an already published result can survive an idle unsubscribe.
      // A first unsubscribe inside any active lease frame is terminal.
      if (!published || inFlight != 0) lost = true;
      notify = null;
      pendingDetach = detach;
      detach = null;
      drain();
    }

    T invoke<T>(T Function() action) {
      if (!owns()) _deny();
      return during(action);
    }

    bool current({bool fromProof = false}) =>
        during<bool>(() {
          if (checked || checkingProof && !fromProof) {
            lost = true;
            return false;
          }
          if (!owns()) return false;
          checked = true;
          var live = false;
          try {
            live =
                _current() &&
                owns() &&
                _native.live(ticket, handle) &&
                owns() &&
                _current() &&
                owns();
            return live;
          } catch (_) {
            return false;
          } finally {
            if (!live) lost = true;
            checked = false;
          }
        }) &&
        owns();

    bool sample() {
      // Internal proof checks use current directly. A public probe cannot
      // borrow their stack, the commit frame or a native removal callback.
      if (inFlight != 0) {
        lost = true;
        return false;
      }
      return current();
    }

    void finish(bool revoked) {
      if (released) return;
      released = true;
      final callback = notify;
      notify = null;
      during<void>(() {
        if (revoked) callback?.call();
      });
    }

    void revoke() => finish(true);
    _revoke = revoke;
    try {
      if (!invoke(_current) ||
          !owns() ||
          _origin.scheme != 'https' ||
          _origin.host.isEmpty ||
          _origin.port != 443 ||
          _origin.authority.contains('@') ||
          _origin.hasQuery ||
          _origin.hasFragment ||
          _origin.path.isNotEmpty && _origin.path != '/' ||
          !owns())
        _deny();
      attempted = true;
      // Do not capture the borrowed PIN in a closure shared with the lease.
      final EntryReservation reservation;
      ++inFlight;
      try {
        reservation = _native.reserve(ticket, handle, command, digits);
      } finally {
        --inFlight;
        drain();
      }
      if (!current()) _deny();
      final fields = invoke(
        () => Map<String, Object>.unmodifiable(reservation.fields),
      );
      final key = reservation.key;
      if (local ? fields.isNotEmpty : key.isEmpty) _deny();
      final body = local ? null : encodeEntry(op, key, fields);
      if (!local) invoke(() => _match(command, fields));
      if (!current()) _deny();
      return (
        op: op,
        key: key,
        fields: fields,
        current: sample,
        watch: (callback) => during<void Function()>(() {
          if (local || watched || committing) _deny();
          watched = true;
          var done = false;
          try {
            if (!current() || committing) _deny();
            notify = callback;
            invoke(() {
              detach = _native.watch(ticket, handle, revoke);
            });
            if (!current() || committing || detach == null) {
              unwatch();
              _deny();
            }
            done = true;
            return unwatch;
          } finally {
            if (!done) lost = true;
          }
        }),
        sign: (name, uri, encoded, id) => during<EntryProof>(() {
          if (local || !watched || detach == null || signing || committing)
            _deny();
          signing = true;
          var done = false;
          try {
            if (name != op ||
                id != key ||
                encoded != body ||
                uri.toString() !=
                    _origin.replace(path: entryPaths[op]!).toString() ||
                !current() ||
                committing ||
                detach == null)
              _deny();
            final proof = invoke(
              () => _native.sign(
                ticket,
                handle,
                op == 'changeIdentity' ? 'PATCH' : 'POST',
                uri,
                encoded,
                id,
              ),
            );
            final proofCurrent = proof.current;
            bool valid({bool forCommit = false}) =>
                during<bool>(() {
                  bool eligible() =>
                      signing &&
                      watched &&
                      owns() &&
                      detach != null &&
                      committing == forCommit;
                  // An observer that cannot prove the original reservation live
                  // cannot later resume it. This includes a late public proof read
                  // during the private commit or the caller's result iteration.
                  if (checkingProof || checked || !eligible()) {
                    lost = true;
                    return false;
                  }
                  checkingProof = true;
                  try {
                    final live =
                        current(fromProof: true) &&
                        eligible() &&
                        proofCurrent() &&
                        eligible() &&
                        current(fromProof: true) &&
                        eligible();
                    if (!live) lost = true;
                    return live;
                  } catch (_) {
                    lost = true;
                    return false;
                  } finally {
                    checkingProof = false;
                  }
                }) &&
                owns();

            if (!valid()) _deny();
            final bound = (
              device: proof.device,
              session: proof.session,
              flow: proof.flow,
              receipt: proof.receipt,
              current: () => valid(),
            );
            entryHeaders(op, id, fields.containsKey('flow_id'), bound);
            if (!valid() || committing || detach == null) _deny();
            signedCurrent = () => valid(forCommit: true);
            done = true;
            return bound;
          } finally {
            if (!done) lost = true;
          }
        }),
        commit: (result) =>
            during<bool>(() {
              if (committing) {
                lost = true;
                return false;
              }
              // Even iterating a caller-supplied map can synchronously reenter.
              committing = true;
              try {
                if (!owns() ||
                    checked ||
                    checkingProof ||
                    !local && (signedCurrent == null || detach == null))
                  return false;
                final value = invoke(
                  () => Map<String, Object>.unmodifiable(result),
                );
                bool authorized() =>
                    owns() &&
                    (local
                        ? value.isEmpty && current()
                        : detach != null &&
                              signedCurrent!() &&
                              detach != null) &&
                    owns();
                if (!authorized() ||
                    !invoke(() => _native.commit(ticket, handle, value))) {
                  return false;
                }
                // Keep the proof and watch through the entire post-CAS check.
                // Committing remains latched even after publication.
                published = authorized();
                return published;
              } finally {
                if (!published) lost = true;
              }
            }) &&
            owns(),
        release: () => finish(false),
      );
    } catch (_) {
      finish(false);
      _deny();
    } finally {
      _taking = false;
    }
  }
}
