import 'dart:typed_data';

import '../access/controller.dart' show Gate;
import 'controller.dart';
import 'entry_claims.dart';
import 'entry_encode.dart';
import 'entry_sign.dart';
import 'entry_strings.dart';
import 'live_entry.dart';

Never _deny() => throw const FormatException();

/// Clearing a stale challenge and receiving a stricter control are allowed.
/// A refresh that retains a step must still pass the final evidence check.
bool entryRequestCurrent(EntryImage image, EntryCommand command, DateTime at) {
  if (!at.isUtc ||
      !image.canonicalIds ||
      command.flow != null && !entryId(command.flow) ||
      command.challenge != null && !entryId(command.challenge) ||
      !image.device.pinGrant.live ||
      command.step != null && !sameStep(command.step, image.step))
    return false;
  if (command.op == 'cancelAuth' ||
      command.op == 'refreshLocked' ||
      command.op == 'startAuth')
    return true;
  return image.step == null
      ? command.step == null && command.flow == null
      : image.liveStep(at);
}

/// Check the operation against a protected image before withdrawing any
/// input. A caller-supplied Step is never a grant.
void authorizeEntry(
  EntryImage image,
  EntryCommand c,
  Uint8List? digits,
  DateTime now,
) {
  if (!entryRequestCurrent(image, c, now) ||
      (c.op == 'unlock') != (digits != null) ||
      digits != null && (digits.length != 6 || digits.any((n) => n > 9)))
    _deny();
  checkEntryCommand(image, c);
}

/// Validate the predecessor before withdrawal and the successor before commit.
/// Each step can carry only its own challenge, QR binding, actor or revision.
void checkEntryImage(EntryImage image) {
  final s = image.step, d = image.device;
  final owner = d.owner;
  if (owner != null &&
          (!d.hasDevice ||
              !owner.valid ||
              !entryNumber(owner.generation) ||
              !entryNumber(owner.epoch) ||
              !entryNumber(owner.pinEpoch)) ||
      d.read && (owner == null || !d.lease || d.gate != Gate.opened))
    _deny();
  if (s == null) {
    if (!image.cleared || d.flow != null) _deny();
    return;
  }
  final stage = s.next, p = s.purpose;
  final edit = editing(p), otp = otpStage(s);
  final deadline = image.expires;
  final desktop = const {'MC', 'WN', 'WB'}.contains(d.platform);
  if (deadline == null ||
      !deadline.isUtc ||
      deadline.microsecond != 0 ||
      !entryNumber(deadline.millisecondsSinceEpoch) ||
      d.flow != null &&
          (d.flow != s.flow ||
              stage != Stage.pin && stage != Stage.registered) ||
      registration(p) && desktop ||
      p == Purpose.link && !desktop ||
      edit != (image.actor != null) ||
      edit && !matchesEntryActor(image, image.actor) ||
      (stage == Stage.edit) != (image.editRevision != null) ||
      image.editRevision != null && !entryNumber(image.editRevision!) ||
      (stage == Stage.qr) != (image.binding != null) ||
      image.binding?.trim() == '' ||
      !otp && image.challenge != null ||
      otp && edit && image.challenge == null)
    _deny();
  final allowed = switch (stage) {
    Stage.sms || Stage.email => otp,
    Stage.profile ||
    Stage.pair ||
    Stage.approval ||
    Stage.registered => registration(p) && !d.read && d.owner == null,
    Stage.edit => edit,
    Stage.qr => p == Purpose.link,
    Stage.pin => p == Purpose.login || p == Purpose.link,
    _ => false,
  };
  if (!allowed) _deny();
}

/// Reusable immutable preconditions. Authorization checks the live grant and
/// borrowed digits separately. A receipt must never reacquire the digits.
void checkEntryCommand(EntryImage image, EntryCommand c) {
  checkEntryImage(image);
  final d = image.device, p = c.purpose, s = c.step;
  final isPin = c.op == 'unlock';
  final edit = editing(p), enrolling = registration(p);
  final desktop = const {'MC', 'WN', 'WB'}.contains(d.platform);
  if (!image.canonicalIds ||
      !d.online ||
      !desktop && !const {'IP', 'AN', 'PA', 'TA'}.contains(d.platform) ||
      !entryNumber(d.revision) ||
      !entryNumber(image.serial) ||
      c.ref == '' ||
      c.flow != null && !entryId(c.flow) ||
      c.challenge != null && !entryId(c.challenge) ||
      c.binding == '' ||
      isPin != (c.revision != null) ||
      (c.op == 'beginEdit' || c.op == 'approveQR') != (c.actor != null) ||
      c.actor != null && !matchesEntryActor(image, c.actor) ||
      c.op != 'approveQR' && (c.binding != null || c.accept != null) ||
      c.op != 'approveQR' && c.op != 'claimQR' && c.challenge != null ||
      !isPin && c.flow != s?.flow ||
      s != null && (!sameStep(s, image.step) || s.purpose != p) ||
      edit && s != null && !matchesEntryActor(image, image.actor))
    _deny();
  if (c.op != 'cancelAuth') {
    if (d.pending ||
        d.policy.stopAll ||
        d.policy.requiredUpgrade ||
        enrolling && (desktop || d.policy.stopRegistration) ||
        (p == Purpose.login || p == Purpose.link || isPin && c.flow != null) &&
            d.policy.stopLogin)
      _deny();
  }
  final ok = switch (c.op) {
    'startAuth' =>
      (image.step == null ||
              p == Purpose.newOwner &&
                  image.step?.next == Stage.pin &&
                  const {Gate.timed, Gate.remote}.contains(d.gate)) &&
          s == null &&
          c.ref != null &&
          (p == Purpose.login || enrolling),
    'createQR' =>
      desktop &&
          image.step == null &&
          s == null &&
          p == Purpose.link &&
          c.ref != null,
    'approveQR' =>
      const {'IP', 'AN'}.contains(d.platform) &&
          p == Purpose.link &&
          s == null &&
          c.ref == null &&
          c.challenge != null &&
          c.binding != null &&
          c.accept != null,
    'claimQR' =>
      desktop &&
          p == Purpose.link &&
          s?.next == Stage.qr &&
          c.challenge == c.flow &&
          image.binding != null &&
          c.ref != null,
    'sendOTP' =>
      otpStage(s) && (c.ref == null || enrolling && s!.next == Stage.email),
    'checkOTP' => otpStage(s) && c.ref != null && image.challenge != null,
    'profile' => enrolling && s?.next == Stage.profile && c.ref != null,
    'register' => enrolling && s?.next == Stage.pair && c.ref != null,
    'approval' => enrolling && s?.next == Stage.approval && c.ref != null,
    'beginEdit' => edit && s == null && image.step == null && c.ref != null,
    'changeIdentity' =>
      edit &&
          s?.next == Stage.edit &&
          c.ref != null &&
          image.editRevision != null,
    'cancelAuth' =>
      s != null &&
          c.ref == s.flow &&
          (otpStage(s) ||
              enrolling &&
                  const {
                    Stage.profile,
                    Stage.pair,
                    Stage.approval,
                  }.contains(s.next) ||
              edit && s.next == Stage.edit ||
              s.next == Stage.pin && (p == Purpose.login || p == Purpose.link)),
    'unlock' =>
      p == null &&
          s == null &&
          c.ref == null &&
          d.gate == Gate.pin &&
          !d.read &&
          d.owner == null &&
          d.type &&
          c.revision == d.revision &&
          c.flow == d.flow &&
          (c.flow == null
              ? d.hasDevice && image.step == null
              : image.step?.next == Stage.pin &&
                    image.step?.flow == c.flow &&
                    const {
                      Purpose.login,
                      Purpose.link,
                    }.contains(image.step?.purpose)),
    'refreshLocked' => p == null && s == null && c.ref == null,
    _ => false,
  };
  if (!ok) _deny();
}

bool entryOperationKey(String key, String? ref, String op) =>
    (!const {'beginEdit', 'sendOTP', 'checkOTP', 'register'}.contains(op) ||
        entryId(key)) &&
    key.isNotEmpty &&
    key.length <= 256 &&
    key != ref &&
    key.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);

bool entryOrigin(Uri origin) =>
    origin.scheme == 'https' &&
    origin.host.isNotEmpty &&
    origin.port == 443 &&
    !origin.authority.contains('@') &&
    !origin.hasQuery &&
    !origin.hasFragment &&
    (origin.path.isEmpty || origin.path == '/');

EntryRequest bindEntryRequest(
  Object ticket,
  Object handle,
  Uri origin,
  EntryImage before,
  EntryCommand c,
  EntryDeposit deposit,
  EntryVocabulary words,
) {
  requireEntryVocabulary(words);
  final key = deposit.key, m = deposit.material;
  if (!entryOrigin(origin) || !entryOperationKey(key, c.ref, c.op)) _deny();
  final fields = <String, Object>{'operation_id': key};
  final p = c.purpose, flow = c.flow;
  final device = before.device;
  ProtectedProof proof() {
    if (m is! ProtectedProof || m.value == c.ref || m.value.isEmpty) _deny();
    return m;
  }

  switch (c.op) {
    case 'profile':
    case 'approval':
      if (m != null) _deny();
      return EntryRequest(
        ticket,
        handle,
        before,
        c,
        deposit.seal,
        (key: key, fields: const <String, Object>{}),
        null,
        null,
        null,
        origin: origin,
        vocabulary: words,
      );
    case 'startAuth':
      if (m is! PhoneNumber || m.value == c.ref) _deny();
      fields.addAll({
        'purpose': entryPurpose(p),
        'phone': m.value,
        'platform': device.platform,
        'device_public_id': before.publicId,
      });
    case 'createQR':
      if (m is! QrBinding || m.value == c.ref) _deny();
      fields.addAll({
        'platform': device.platform,
        'device_public_id': before.publicId,
        'binding': m.value,
      });
    case 'claimQR':
      fields.addAll({
        'challenge_id': c.challenge!,
        'binding': before.binding!,
        'proof': proof().value,
      });
    case 'approveQR':
      if (m != null) _deny();
      fields.addAll({
        'challenge_id': c.challenge!,
        'binding': c.binding!,
        'decision': decisionWord(words, c.accept!),
      });
    case 'checkOTP':
    case 'sendOTP':
      fields.addAll({
        'flow_id': flow!,
        'purpose': entryPurpose(p),
        'channel': c.step!.next.name,
      });
      if (c.op == 'checkOTP') {
        final material = proof();
        if (material.challenge != before.challenge) _deny();
        fields.addAll({
          'challenge_id': before.challenge!,
          'proof': material.value,
        });
      } else {
        if (m != null) _deny();
        if (c.ref != null) fields['destination_ref'] = c.ref!;
      }
    case 'register':
      if (m is! Enrollment ||
          m.envelopes == c.ref ||
          !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(m.user))
        _deny();
      fields.addAll({
        'flow_id': flow!,
        'display_name': m.name,
        'username': m.user,
        'credential_envelopes': m.envelopes,
        if (m.invite != null) 'invite_ref': m.invite!,
      });
    case 'beginEdit':
    case 'changeIdentity':
      final material = proof();
      final edit = c.op == 'changeIdentity';
      if (material.revision == null ||
          edit && material.revision != before.editRevision ||
          !edit && material.envelopes != null ||
          edit && material.target != null)
        _deny();
      fields.addAll({
        'purpose': entryPurpose(p),
        'proof': material.value,
        'revision': material.revision!,
        if (edit) 'flow_id': flow!,
        if (material.target != null) 'target_ref': material.target!,
        if (material.envelopes != null)
          'credential_envelopes': material.envelopes!,
      });
    case 'cancelAuth':
      if (m != null) _deny();
      fields['flow_id'] = flow!;
    case 'unlock':
      fields.addAll({
        'revision': device.revision,
        'proof': proof().value,
        if (flow != null) 'flow_id': flow,
      });
    case 'refreshLocked':
      if (m != null) _deny();
    default:
      _deny();
  }
  if (!canonicalEntryFields(fields)) _deny();
  final body = encodeEntry(c.op, key, fields);
  return EntryRequest(
    ticket,
    handle,
    before,
    c,
    deposit.seal,
    (key: key, fields: fields),
    c.op == 'changeIdentity' ? 'PATCH' : 'POST',
    origin.replace(path: entryPaths[c.op]!),
    body,
    origin: origin,
    vocabulary: words,
  );
}
