import 'dart:typed_data';

import '../access/controller.dart';
import 'controller.dart';
import 'device_authority.dart' show PinGrant, PinState;
import 'entry_outcome.dart' show checkEntryReceiptShape;
import 'entry_sign.dart';
import 'live_device.dart';
import 'live_entry.dart';

/// Canonical authenticated read of one installed issuer. Replace the object
/// on every durable change, including independent changes of session or
/// rights. Journal-only reservations do not mutate the visible image.
final class EntryImage {
  const EntryImage({
    required this.device,
    required this.publicId,
    required this.serial,
    this.step,
    this.challenge,
    this.binding,
    this.editRevision,
    this.actor,
    this.expires,
  }) : _enrollment = null,
       _fromControl = false;

  // Only a protected control commit can preserve a registered enrollment
  // across a refresh. Keep the original image, never a chain of old sessions.
  EntryImage._control(EntryImage staged, this.device, this._enrollment)
    : _fromControl = true,
      publicId = staged.publicId,
      serial = staged.serial,
      step = staged.step,
      challenge = staged.challenge,
      binding = staged.binding,
      editRevision = staged.editRevision,
      actor = staged.actor,
      expires = staged.expires;

  final EntryImage? _enrollment;
  final bool _fromControl;
  bool get canonicalIds =>
      entryId(publicId) &&
      (step == null || entryId(step!.flow)) &&
      (device.flow == null || entryId(device.flow)) &&
      (challenge == null || entryId(challenge));

  bool samePrincipal(EntryImage prior) =>
      identical(device.installation, prior.device.installation) &&
      canonicalIds &&
      prior.canonicalIds &&
      publicId == prior.publicId &&
      device.platform.isNotEmpty &&
      device.platform == prior.device.platform &&
      device.build.trim().isNotEmpty &&
      device.build == prior.device.build &&
      device.locale.trim().isNotEmpty &&
      device.locale == prior.device.locale;

  /// Changing the local PIN witness cannot refresh a flow. A signed OTP
  /// may tighten its limit. Its exact expiry is checked by EntryEvidence.
  bool validLifetimeAfter(EntryImage prior) {
    if (!prior.canonicalLifetime || !canonicalLifetime) return false;
    final a = prior.step, b = step;
    if (a == null || b == null || a.flow != b.flow) return true;
    if (a.purpose != b.purpose || expires!.isAfter(prior.expires!))
      return false;
    if (expires == prior.expires) return true;
    return a.next == b.next &&
        (b.next == Stage.sms || b.next == Stage.email) &&
        entryId(challenge) &&
        challenge != prior.challenge;
  }

  bool newerThan(EntryImage prior) =>
      validLifetimeAfter(prior) &&
      samePrincipal(prior) &&
      entryNumber(prior.serial) &&
      entryNumber(serial) &&
      serial > prior.serial &&
      entryNumber(prior.device.revision) &&
      entryNumber(device.revision) &&
      device.revision >= prior.device.revision;

  bool get cleared =>
      step == null &&
      expires == null &&
      challenge == null &&
      binding == null &&
      actor == null &&
      editRevision == null;

  // Shape is checked even on cold reads. A well-formed but expired step
  // may still be presented for cancellation or a permitted local clear.
  bool get canonicalLifetime {
    final until = expires;
    return step == null
        ? cleared
        : until != null &&
              until.isUtc &&
              until.microsecond == 0 &&
              entryNumber(until.millisecondsSinceEpoch);
  }

  bool liveStep(DateTime at) {
    return step != null &&
        canonicalIds &&
        canonicalLifetime &&
        liveDeadline(expires, at);
  }

  /// Applies to both a retained step and a continuation of the same flow.
  /// Do not require a historical predecessor's retired PIN grant to be live.
  bool boundedBy(EntryImage prior, DateTime at) =>
      liveStep(at) &&
      prior.liveStep(at) &&
      samePrincipal(prior) &&
      step!.flow == prior.step!.flow &&
      step!.purpose == prior.step!.purpose &&
      !expires!.isAfter(prior.expires!);

  bool retains(EntryImage prior, DateTime at) =>
      boundedBy(prior, at) &&
      expires == prior.expires &&
      sameStep(step, prior.step) &&
      challenge == prior.challenge &&
      binding == prior.binding &&
      identical(actor, prior.actor) &&
      editRevision == prior.editRevision;

  bool _sameEnrollment(EntryImage prior, DateTime at) =>
      retains(prior, at) &&
      step?.next == Stage.registered &&
      (step!.purpose == Purpose.signup || step!.purpose == Purpose.newOwner) &&
      step!.flow.trim().isNotEmpty &&
      device.flow == prior.device.flow &&
      (device.flow == null || device.flow == step!.flow) &&
      device.hasDevice == prior.device.hasDevice &&
      device.owner == null &&
      prior.device.owner == null &&
      !device.read &&
      !prior.device.read &&
      actor == null &&
      prior.actor == null &&
      editRevision == null &&
      prior.editRevision == null;

  bool carries(EntryImage enrollment, DateTime at) =>
      !enrollment._fromControl &&
      (identical(this, enrollment) || identical(_enrollment, enrollment)) &&
      _sameEnrollment(enrollment, at) &&
      entryNumber(serial) &&
      entryNumber(enrollment.serial) &&
      entryNumber(device.revision) &&
      entryNumber(enrollment.device.revision) &&
      (identical(this, enrollment) ||
          serial > enrollment.serial &&
              device.revision > enrollment.device.revision);
  final DeviceSnapshot device;
  final String publicId;
  final int serial;
  final Step? step;
  final String? challenge, binding;
  final int? editRevision;
  final Stamp? actor;
  final DateTime? expires;

  // Preserve the authenticated projection verbatim. Only the live grant
  // changes, and only the registered PIN refresh can carry enrollment.
  EntryImage _issue(PinGrant grant, [EntryImage? enrollment]) {
    final d = device;
    return EntryImage._control(this, (
      installation: d.installation,
      pinGrant: grant,
      platform: d.platform,
      build: d.build,
      locale: d.locale,
      online: d.online,
      hasDevice: d.hasDevice,
      lease: d.lease,
      pending: d.pending,
      type: d.type,
      ring: d.ring,
      read: d.read,
      revision: d.revision,
      gate: d.gate,
      owner: d.owner,
      flow: d.flow,
      policy: d.policy,
    ), enrollment);
  }

  /// Only called inside the protected enrollment spend, after the sealed
  /// projection, account, generation and receipt chain have been verified.
  EntryImage commitRegistration(
    EntryImage expected,
    RegistrationClaim claim,
    PublishedEntry enrollment,
    DateTime at,
  ) {
    final grant = expected.device.pinGrant, owner = device.owner;
    if (!newerThan(expected) ||
        !cleared ||
        device.revision != expected.device.revision ||
        !identical(device.pinGrant, grant) ||
        !grant.live ||
        device.flow != null ||
        device.policy.stopRegistration ||
        !enrollment.enrolls(expected, claim, at) ||
        owner == null ||
        !readable(this, owner) ||
        owner.account != enrollment.account ||
        owner.generation != enrollment.generation ||
        !claim.matches(expected.device, expected.step)) {
      throw const FormatException();
    }
    return _issue(grant.successor(claim.operation));
  }
}

bool sameStep(Step? a, Step? b) => a == null || b == null
    ? a == b
    : a.flow == b.flow && a.next == b.next && a.purpose == b.purpose;

bool entryNumber(int value) => value > 0 && value <= 9007199254740991;

/// Server entry identifiers, including the flow and challenge handed to
/// phone verification. Opaque native handles and proof bodies are separate.
bool entryId(String? value) =>
    value != null && RegExp(r'^[A-Za-z0-9_-]{1,96}$').hasMatch(value);

bool canonicalEntryFields(Map<String, Object> fields) {
  for (final key in const {
    'flow_id',
    'challenge_id',
    'account_id',
    'receipt_id',
    'device_public_id',
    'destination_ref',
    'target_ref',
    'invite_ref',
  }) {
    if (!fields.containsKey(key)) continue;
    final value = fields[key];
    if (value is! String || !entryId(value)) return false;
  }
  return true;
}

bool liveDeadline(DateTime? deadline, DateTime at) =>
    at.isUtc &&
    deadline != null &&
    deadline.isUtc &&
    entryNumber(deadline.millisecondsSinceEpoch) &&
    at.isBefore(deadline);

bool readable(EntryImage image, Stamp? actor) =>
    image.device.pinGrant.live && matchesEntryActor(image, actor);

/// Check the immutable actor in the signed predecessor. A successful write
/// can already have retired its grant. Live authorization uses readable.
bool matchesEntryActor(EntryImage image, Stamp? actor) {
  final d = image.device;
  return actor != null &&
      d.hasDevice &&
      actor.valid &&
      entryNumber(actor.generation) &&
      entryNumber(actor.epoch) &&
      entryNumber(actor.pinEpoch) &&
      identical(actor, d.owner) &&
      d.online &&
      d.lease &&
      d.read &&
      !d.pending &&
      d.gate == Gate.opened &&
      !d.policy.stopAll &&
      !d.policy.requiredUpgrade;
}

/// Signed vocabulary for this release. Validate the exact protocol literals
/// before reservation, receipt handling or recovery.
typedef EntryVocabulary = ({
  String accept,
  String decline,
  String accepted,
  String declined,
  String cancelled,
});

/// Only the material required by the wire encoder can cross the vault
/// boundary. Neither the borrowed PIN nor any signing key belongs here.
sealed class EntryMaterial {
  const EntryMaterial();
}

final class PhoneNumber extends EntryMaterial {
  const PhoneNumber(this.value);
  final String value;
}

final class ProtectedProof extends EntryMaterial {
  const ProtectedProof(
    this.value, {
    this.challenge,
    this.target,
    this.envelopes,
    this.revision,
  });
  final String value;
  final String? challenge, target, envelopes;
  final int? revision;
}

final class Enrollment extends EntryMaterial {
  const Enrollment(this.name, this.user, this.envelopes, this.invite);
  final String name, user, envelopes;
  final String? invite;
}

final class QrBinding extends EntryMaterial {
  const QrBinding(this.value);
  final String value;
}

typedef EntryDeposit = ({Object seal, String key, EntryMaterial? material});

/// The same request object is pinned in the protected reservation table.
/// The native side persists its exact bytes and operation identity.
final class EntryRequest {
  EntryRequest(
    this.ticket,
    this.handle,
    this.before,
    this.command,
    this.seal,
    EntryReservation reservation,
    this.method,
    Uri? url,
    this.body, {
    required Uri origin,
    required this.vocabulary,
  }) : origin = Uri.parse(origin.toString()),
       url = url == null ? null : Uri.parse(url.toString()),
       reservation = (
         key: reservation.key,
         fields: Map<String, Object>.unmodifiable(reservation.fields),
       );
  final Object ticket, handle, seal;
  final Uri origin;
  final EntryVocabulary vocabulary;
  final EntryImage before;
  final EntryCommand command;
  final EntryReservation reservation;
  final String? method, body;
  final Uri? url;
  bool get local => method == null;
}

/// Independently authenticated, command-specific evidence. For a local
/// approval the proof covers the original pending enrollment, account,
/// generation and positive server decision. No transport result is evidence.
final class EntryEvidence {
  EntryEvidence(
    this.request,
    this.token,
    Map<String, Object> payload,
    EntryImage after, {
    this.signature,
    this.opened,
    this.restart,
    this.approvedAccount,
    this.approvedGeneration,
    this.lockedUntil,
    this.challengeDeadline,
  }) : _staged = after,
       result = Map.unmodifiable(payload);
  final EntryRequest request;
  final Object token;

  /// Exact signature receipt returned by the signer. Local commits omit it.
  final Object? signature;
  final Map<String, Object> result;
  final EntryImage _staged;
  EntryImage? _committed;
  EntryImage get after => _committed ?? _staged;

  bool get control =>
      request.command.op == 'unlock' || request.command.op == 'refreshLocked';

  /// A timed restriction issues just a deadline. A PIN renewal may carry a
  /// registered receipt but cannot be presented as an open session.
  EntryOutput? get output => switch (request.command.op) {
    'unlock'
        when result['state'] == 'open' || result['state'] == 'start_over' =>
      EntryOutput.access,
    'unlock' ||
    'refreshLocked' when result['state'] == 'timed' => EntryOutput.timing,
    'refreshLocked'
        when result['state'] == 'pin' && after.step?.next == Stage.registered =>
      EntryOutput.renewal,
    'register' || 'approval' when after.step?.next == Stage.registered =>
      EntryOutput.enrollment,
    'sendOTP' ||
    'beginEdit' when after.step?.next == Stage.sms => EntryOutput.sms,
    _ => null,
  };

  /// The signed Unix milliseconds describe the flow for startAuth and the
  /// returned challenge for issuance. Never infer OTP lifetime from a flow.
  final DateTime? challengeDeadline;

  /// Validate the whole sealed transition at each use. This includes the
  /// request, receipt and exact successor, even without an HTTP response
  /// (local commits and crash reconciliation). No callbacks or grant spends.
  bool validAt(DateTime at) {
    try {
      if (_staged._fromControl || !_lifetime(at)) return false;
      checkEntryReceiptShape(this, at);
      return !control || _controlAt(at);
    } catch (_) {
      return false;
    }
  }

  bool _lifetime(DateTime at) {
    final prior = request.before, next = after, op = request.command.op;
    final challenge = challengeDeadline;
    // Only the signed challenge and an earlier, authenticated predecessor
    // can constrain a resend. No caller-supplied rounded clock is trusted.
    final bound =
        op == 'sendOTP' &&
            challenge != null &&
            prior.expires != null &&
            prior.expires!.isBefore(challenge)
        ? prior.expires
        : challenge;
    if (!at.isUtc ||
        !canonicalEntryFields(request.reservation.fields) ||
        !canonicalEntryFields(result) ||
        approvedAccount != null && !entryId(approvedAccount) ||
        !next.newerThan(prior) ||
        result.containsKey('expires_at') != (challenge != null) ||
        challenge != null &&
            (!liveDeadline(challenge, at) ||
                challenge.microsecond != 0 ||
                challenge.millisecondsSinceEpoch != result['expires_at'] ||
                !next.liveStep(at) ||
                next.expires != bound) ||
        (result['state'] == 'timed') != (lockedUntil != null) ||
        lockedUntil != null &&
            (!liveDeadline(lockedUntil, at) ||
                lockedUntil!.microsecond != 0 ||
                lockedUntil!.millisecondsSinceEpoch != result['locked_until']))
      return false;
    if (prior.step != null &&
        op != 'cancelAuth' &&
        op != 'startAuth' &&
        !(op == 'refreshLocked' && next.cleared) &&
        !prior.liveStep(at))
      return false;
    if (next.step == null) return next.cleared;
    if (!next.liveStep(at) ||
        challenge == null && next.expires != prior.expires)
      return false;
    if (op == 'startAuth' || op == 'beginEdit' || op == 'createQR') {
      return challenge != null && next.step!.flow != prior.step?.flow;
    }
    return control || op == 'approveQR'
        ? next.retains(prior, at)
        : next.boundedBy(prior, at);
  }

  /// Only a previous timed control can have retired a visible registered
  /// step without retaining its receipt. A later authenticated PIN refresh
  /// may drop that step and its PIN flow together, even after expiry.
  bool get clearsTimedRegistration {
    final old = request.before, d = old.device, step = old.step;
    final projected = _staged.device;
    return request.command.op == 'refreshLocked' &&
        !request.local &&
        signature != null &&
        result['state'] == 'pin' &&
        old._fromControl &&
        old._enrollment == null &&
        d.gate == Gate.timed &&
        !d.read &&
        d.owner == null &&
        old.actor == null &&
        old.editRevision == null &&
        step != null &&
        step.next == Stage.registered &&
        (step.purpose == Purpose.signup || step.purpose == Purpose.newOwner) &&
        (d.flow == null || d.flow == step.flow) &&
        _staged.cleared &&
        projected.flow == null &&
        projected.gate == Gate.pin &&
        !projected.read &&
        projected.owner == null &&
        projected.hasDevice == d.hasDevice &&
        output == null;
  }

  // The outer PIN verifier observes grants but cannot inspect private step
  // lineage. Bind the sole flow-clearing exception to this exact successor.
  static final _resets = Expando<PinGrant>();
  static bool isTimedRegistrationReset(PinGrant prior, PinGrant next) =>
      !prior.live && next.live && identical(_resets[next], prior);

  /// Shared by the receipt verifier and the final protected commit. No
  /// transport data or clock callback is consulted after the final check.
  bool acceptsControl(DateTime at) =>
      control && _committed == null && validAt(at);

  bool _controlGrant() {
    final prior = request.before.device.pinGrant;
    if (!identical(prior, _staged.device.pinGrant)) return false;
    final committed = _committed;
    if (committed == null) return prior.live;
    final next = committed.device.pinGrant;
    return next.follows(prior, request.reservation.key) &&
        clearsTimedRegistration == isTimedRegistrationReset(prior, next);
  }

  // Validate the authoritative bits before the UI can mask a conflicting
  // right. A blank restart screen must not retain raw PIN input permission.
  static PinState _state(DeviceSnapshot d) => (
    grant: d.pinGrant,
    online: d.online,
    lease: d.lease,
    typing: d.type,
    read: d.read,
    pending: d.pending,
    revision: d.revision,
    gate: d.gate,
    owner: d.owner,
    flow: d.flow,
  );

  // The grant-backed post-commit view and the proposed device image share
  // one transition table. Reset can only come from the private enrollment
  // lineage before CAS or the exact successor issued in that CAS.
  static bool matchesPinResult(
    String op,
    PinState before,
    PinState after,
    Map<String, Object> image,
  ) => _matchesPinResult(
    op,
    before,
    after,
    image,
    reset: isTimedRegistrationReset(before.grant, after.grant),
    presentation: true,
  );

  static bool _matchesPinResult(
    String op,
    PinState before,
    PinState after,
    Map<String, Object> image, {
    required bool reset,
    bool presentation = false,
  }) {
    final gate = switch ((op, image['state'])) {
      ('unlock', 'open') => Gate.opened,
      ('unlock', 'start_over') => Gate.blank,
      ('unlock', 'wrong') || ('refreshLocked', 'pin') => Gate.pin,
      ('unlock' || 'refreshLocked', 'timed') => Gate.timed,
      ('unlock', 'locked') || ('refreshLocked', 'remote') => Gate.remote,
      ('unlock' || 'refreshLocked', 'revoked') => Gate.revoked,
      ('unlock', 'unavailable') => Gate.sealed,
      _ => null,
    };
    if (gate == null ||
        !before.online ||
        before.pending ||
        op == 'unlock' &&
            (before.gate != Gate.pin ||
                !before.typing ||
                before.read ||
                before.owner != null) ||
        before.gate == Gate.revoked && gate != Gate.revoked ||
        !after.online ||
        after.pending ||
        !entryNumber(after.revision) ||
        after.revision != before.revision + 1 ||
        image['control_revision'] != after.revision ||
        // A background presentation can be sealed. The authenticated
        // restart projection itself is always blank.
        after.gate != gate &&
            !(presentation &&
                gate == Gate.blank &&
                after.gate == Gate.sealed) ||
        reset &&
            !(op == 'refreshLocked' &&
                gate == Gate.pin &&
                before.gate == Gate.timed)) {
      return false;
    }
    final ends =
        reset ||
        gate == Gate.opened ||
        gate == Gate.blank ||
        gate == Gate.remote ||
        gate == Gate.revoked;
    if (after.flow != (ends ? null : before.flow)) return false;
    final stamp = after.owner;
    if (gate == Gate.opened) {
      return after.read &&
          after.lease &&
          stamp != null &&
          stamp.valid &&
          stamp.generation == image['generation'] &&
          stamp.epoch == image['epoch'] &&
          stamp.pinEpoch == image['pin_epoch'];
    }
    return !after.read &&
        stamp == null &&
        (gate != Gate.blank || !after.typing);
  }

  bool _controlAt(DateTime at) {
    final original = request.before, prior = original.device;
    final projected = after.device, op = request.command.op;
    final gate = projected.gate;
    if (!_controlGrant() ||
        !_matchesPinResult(
          op,
          _state(prior),
          _state(projected),
          result,
          reset: clearsTimedRegistration,
        ) ||
        (gate == Gate.opened) != (opened != null) ||
        (gate == Gate.blank) != (restart != null) ||
        restart?.trim() == '' ||
        gate == Gate.opened && !readable(after, opened)) {
      return false;
    }
    if (gate == Gate.opened ||
        gate == Gate.blank ||
        gate == Gate.remote ||
        gate == Gate.revoked) {
      return _staged.cleared && projected.flow == null;
    }
    if (gate == Gate.pin &&
        original.step?.next == Stage.registered &&
        _staged.step == null)
      return clearsTimedRegistration;
    if (projected.flow != prior.flow) return false;
    if (_staged.step == null) {
      return _staged.cleared &&
          projected.flow == null &&
          (original.step == null || gate == Gate.timed);
    }
    if (!_staged.retains(original, at)) return false;
    if (_staged.step!.next != Stage.registered) return true;
    // A timed response can keep a visible step for the same PIN flow, but
    // never inherits enrollment authority. Only a live renewal may carry it.
    if (!_staged._sameEnrollment(original, at)) return false;
    if (gate == Gate.timed) return after._enrollment == null;
    return output == EntryOutput.renewal &&
        RegistrationClaim.eligible(projected, original.step!.flow) &&
        original.carries(original._enrollment ?? original, at);
  }

  /// Protected exchange calls this only inside a successful control CAS,
  /// after authenticating its exact row and receipt. Constructing a projected
  /// result for verification must not retire the current grant prematurely.
  /// No user callbacks or I/O between consuming the grant and publication.
  EntryImage commitControl(DateTime at) {
    if (!acceptsControl(at)) throw const FormatException();
    final original = request.before;
    final carry = output == EntryOutput.renewal;
    final reset = clearsTimedRegistration;
    final grant = original.device.pinGrant.successor(request.reservation.key);
    final image = _staged._issue(
      grant,
      carry ? original._enrollment ?? original : null,
    );
    if (reset) _resets[grant] = original.device.pinGrant;
    _committed = image;
    return image;
  }

  final Stamp? opened;
  final String? restart, approvedAccount;
  final int? approvedGeneration;
  final DateTime? lockedUntil;
}

enum EntryOutput { access, enrollment, sms, timing, renewal }

/// The handoff intentionally excludes the proof and plaintext request.
final class PublishedEntry {
  PublishedEntry(EntryEvidence e)
    : receipt = e.token,
      command = e.request.command.op,
      operation = e.request.reservation.key,
      prior = e.request.before,
      image = e.after,
      flow = e.request.command.flow,
      state = e.result['state'] as String?,
      opened = e.opened,
      restart = e.restart,
      serverTime = e.result['server_time'] as int?,
      lockedUntil = e.result['locked_until'] as int?,
      deadline = e.lockedUntil,
      account = e.approvedAccount ?? e.result['account_id'] as String?,
      generation = e.approvedGeneration ?? e.result['generation'] as int?;
  final Object receipt;
  final String command, operation;
  final EntryImage prior, image;
  final String? state, flow, account, restart;
  final int? serverTime, lockedUntil, generation;
  final DateTime? deadline;
  final Stamp? opened;

  /// Validate the original pair or approval lifetime, even after several
  /// PIN renewals. A same-looking registered step cannot replace this image.
  bool enrolls(EntryImage current, RegistrationClaim claim, DateTime at) =>
      ((command == 'register' &&
              state == 'committed' &&
              prior.step?.next == Stage.pair) ||
          (command == 'approval' &&
              state == null &&
              prior.step?.next == Stage.approval)) &&
      operation.trim().isNotEmpty &&
      flow == claim.step.flow &&
      entryId(account) &&
      generation != null &&
      entryNumber(generation!) &&
      image.newerThan(prior) &&
      image.device.revision == prior.device.revision &&
      image.boundedBy(prior, at) &&
      sameStep(image.step, claim.step) &&
      current.carries(image, at) &&
      claim.matches(current.device, current.step);

  // The issuer constructs its public handoff separately from the storage
  // row. Compare every field, preserving identity for protected handles.
  bool matches(PublishedEntry other) =>
      identical(receipt, other.receipt) &&
      command == other.command &&
      operation == other.operation &&
      identical(prior, other.prior) &&
      identical(image, other.image) &&
      identical(opened, other.opened) &&
      state == other.state &&
      flow == other.flow &&
      account == other.account &&
      generation == other.generation &&
      restart == other.restart &&
      serverTime == other.serverTime &&
      lockedUntil == other.lockedUntil &&
      deadline == other.deadline &&
      deadline?.isUtc == other.deadline?.isUtc;
}

enum EntryMark { prepared, dispatched, committed }

final class JournalRow {
  const JournalRow(this.request, this.mark, [this.evidence]);
  final EntryRequest request;
  final EntryMark mark;
  final EntryEvidence? evidence;
  EntryImage get image => evidence?.after ?? request.before;
}

typedef SignedEntry = ({
  JournalRow dispatched,
  Object signature,
  EntryProof headers,
});

/// Scoped to one admitted installation, ticket and native grant. All methods
/// are synchronous. The platform independently enforces grant/step, target,
/// current policy, consent, epoch, expected image and trusted time in storage.
/// withdraw records ownership before allocation and irreversibly takes the
/// exact purpose-bound input or verifier. The digits are borrowed only here.
/// For an edit only a fresh open-PIN authorization may release material.
/// A login number may have a separate replacement permit for newOwner.
/// Neither a discarded login permit nor its verifier may be reused.
abstract interface class EntryKeyStore {
  EntryImage read();
  EntryDeposit withdraw(
    Object handle,
    EntryImage expected,
    EntryCommand command,
    Uint8List? digits,
  );

  /// CAS of the canonical row and complete image, including the durable
  /// reservation on first insertion. At commit reverify all signed evidence,
  /// consume it once, install its post-image and issue its output atomically.
  /// For unlock and refreshLocked the committed grant must be the single
  /// successor of the exact prior grant for request.reservation.key. Generate
  /// that successor by calling next.evidence!.commitControl(at) in the successful
  /// CAS and publishing the returned image. The projected image must still
  /// carry the prior grant while the receipt and payload are checked.
  bool exchange(JournalRow? expected, JournalRow next);
  JournalRow? journal(Object handle);

  /// Only an exact persisted dispatched row can spend a signing permit.
  SignedEntry sign(JournalRow dispatched);
  EntryEvidence authenticated(JournalRow prior);
  void Function() onRevoked(Object handle, void Function() revoked);

  /// Tombstone even partial withdrawal. Keep remote uncertainty durable and
  /// invalidate this handle's signing rights. Never restore a spent secret.
  /// Retain committed output permits only after the issuer confirms acceptance
  /// and successful watcher removal. A lost or abandoned request retains none.
  void retire(Object handle, {bool accepted = false});
}
