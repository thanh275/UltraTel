import 'controller.dart';
import 'device_outcome.dart' show DeviceEpoch;
import 'entry_check.dart';
import 'entry_claims.dart';
import 'entry_decode.dart';
import 'entry_encode.dart';
import 'entry_operation.dart'
    show checkEntryCommand, checkEntryImage, entryOperationKey, entryOrigin;
import 'entry_sign.dart' show entryPaths;
import 'entry_strings.dart';

Never _deny() => throw const FormatException();

/// The caller authenticates the release and signature against the live ledger.
/// Compare the independently supplied payload with the frozen receipt. The same
/// transition check runs again without transport data at CAS and at release.
void verifyEntryOutcome(
  JournalRow prior,
  EntryEvidence evidence,
  Map<String, Object> wire,
  EntryVocabulary vocabulary,
  DateTime now,
) {
  requireEntryVocabulary(vocabulary);
  final r = prior.request;
  if (!identical(evidence.request, r) ||
      r.vocabulary != vocabulary ||
      prior.evidence != null ||
      prior.mark != (r.local ? EntryMark.prepared : EntryMark.dispatched) ||
      !(evidence.control
          ? evidence.acceptsControl(now)
          : evidence.validAt(now)))
    _deny();
  if (r.local) {
    if (wire.isNotEmpty) _deny();
    return;
  }
  final decoded = decodeEntry(r.command.op, wire);
  if (evidence.result.length != decoded.length ||
      decoded.entries.any((item) => item.value != evidence.result[item.key]))
    _deny();
}

/// Revalidate the signed bytes and all fields derived from the command and
/// authenticated predecessor. Opaque proof material remains inside the seal.
void _checkRequest(EntryRequest r) {
  final c = r.command, before = r.before;
  final fields = r.reservation.fields, key = r.reservation.key;
  requireEntryVocabulary(r.vocabulary);
  checkEntryCommand(before, c);
  if (!entryOrigin(r.origin) ||
      !entryOperationKey(key, c.ref, c.op) ||
      identical(r.ticket, r.handle) ||
      identical(r.ticket, r.seal) ||
      identical(r.handle, r.seal) ||
      r.local != (c.op == 'profile' || c.op == 'approval'))
    _deny();
  if (r.local) {
    if (r.url != null || r.body != null || fields.isNotEmpty) _deny();
    return;
  }

  if (r.method != (c.op == 'changeIdentity' ? 'PATCH' : 'POST') ||
      r.url?.toString() !=
          r.origin.replace(path: entryPaths[c.op]!).toString() ||
      r.body != encodeEntry(c.op, key, fields) ||
      fields.containsKey('purpose') &&
          fields['purpose'] != entryPurpose(c.purpose) ||
      fields.containsKey('flow_id') && fields['flow_id'] != c.flow ||
      fields.containsKey('proof') && fields['proof'] == c.ref)
    _deny();
  switch (c.op) {
    case 'startAuth':
    case 'createQR':
      if (fields['device_public_id'] != before.publicId ||
          fields['platform'] != before.device.platform ||
          fields[c.op == 'startAuth' ? 'phone' : 'binding'] == c.ref)
        _deny();
    case 'sendOTP':
    case 'checkOTP':
      if (fields['channel'] != c.step!.next.name ||
          (c.op == 'sendOTP'
              ? fields['destination_ref'] != c.ref
              : fields['challenge_id'] != before.challenge))
        _deny();
    case 'register':
      if (fields['credential_envelopes'] == c.ref ||
          !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$')
              .hasMatch(fields['username'] as String))
        _deny();
    case 'changeIdentity':
      if (fields['revision'] != before.editRevision) _deny();
    case 'approveQR':
      if (fields['challenge_id'] != c.challenge ||
          fields['binding'] != c.binding ||
          fields['decision'] != decisionWord(r.vocabulary, c.accept!))
        _deny();
    case 'claimQR':
      if (fields['challenge_id'] != c.challenge ||
          fields['binding'] != before.binding)
        _deny();
    case 'unlock':
      if (fields['flow_id'] != c.flow || fields['revision'] != c.revision)
        _deny();
    case 'beginEdit':
    case 'cancelAuth':
    case 'refreshLocked':
      break;
    default:
      _deny();
  }
}

/// Structural half of EntryEvidence.validAt. This function never calls a
/// publication or validity method. Control grant lineage remains private to
/// EntryEvidence so the same immutable receipt survives a successful commit.
void checkEntryReceiptShape(EntryEvidence e, DateTime at) {
  final r = e.request, c = r.command, before = r.before, after = e.after;
  final a = before.device, b = after.device, result = e.result;
  _checkRequest(r);
  checkEntryImage(after);
  if (r.local != (e.signature == null) ||
      identical(e.token, e.signature) ||
      identical(e.token, r.ticket) ||
      identical(e.token, r.handle) ||
      identical(e.token, r.seal) ||
      e.signature != null &&
          (identical(e.signature, r.ticket) ||
              identical(e.signature, r.handle) ||
              identical(e.signature, r.seal)) ||
      !b.pinGrant.live ||
      !b.online ||
      c.op != 'cancelAuth' &&
          (b.pending ||
              b.policy.stopAll ||
              b.policy.requiredUpgrade ||
              registration(c.purpose) && b.policy.stopRegistration ||
              (c.purpose == Purpose.login ||
                      c.purpose == Purpose.link ||
                      c.op == 'unlock' && c.flow != null) &&
                  b.policy.stopLogin))
    _deny();
  if (r.local) {
    if (result.isNotEmpty) _deny();
  } else {
    checkEntryStep(c.op, r.reservation.fields, decodeEntry(c.op, result));
  }

  final approval = c.op == 'approval';
  if (approval != (e.approvedAccount != null) ||
      approval != (e.approvedGeneration != null) ||
      approval &&
          (!entryId(e.approvedAccount) || !entryNumber(e.approvedGeneration!)))
    _deny();
  if (e.control) return;

  final clearFlow =
      c.op == 'cancelAuth' && c.flow == a.flow ||
      c.op == 'startAuth' && c.purpose == Purpose.newOwner;
  if (e.opened != null ||
      e.restart != null ||
      b.read && !a.read ||
      b.owner != null && !identical(a.owner, b.owner) ||
      b.revision != a.revision ||
      b.flow != (clearFlow ? null : a.flow) ||
      identical(a.pinGrant, b.pinGrant) &&
          !DeviceEpoch.continuous(before, after))
    _deny();

  final p = c.purpose!, state = result['state'];
  void requireStep(Stage stage, String flow) {
    if (!sameStep(after.step, Step(flow, stage, p)) ||
        !after.liveStep(at) ||
        stage == Stage.registered && !after.carries(after, at) ||
        editing(p) && !identical(after.actor, c.actor ?? before.actor))
      _deny();
  }

  switch (c.op) {
    case 'startAuth':
    case 'beginEdit':
      requireStep(
        result['next'] == 'sms' ? Stage.sms : Stage.email,
        result['flow_id'] as String,
      );
      // Only beginEdit receives a challenge here. A fresh startAuth still
      // needs its separate, independently authenticated sendOTP.
      if (c.op == 'startAuth' &&
          result.containsKey('retry_at') &&
          (!entryId(r.reservation.key) ||
              result['next'] != 'sms' ||
              (c.purpose != Purpose.signup && c.purpose != Purpose.newOwner)))
        _deny();
      if (c.op == 'beginEdit'
          ? !entryId(after.challenge) ||
                after.challenge != result['challenge_id']
          : after.challenge != null)
        _deny();
    case 'sendOTP':
      requireStep(c.step!.next, c.flow!);
      if (after.challenge != result['challenge_id'] ||
          after.challenge == before.challenge)
        _deny();
    case 'checkOTP':
      final next = switch (result['next']) {
        'edit' => Stage.edit,
        'email' => Stage.email,
        'profile' => Stage.profile,
        'pin' => Stage.pin,
        _ => _deny(),
      };
      requireStep(next, c.flow!);
      if (after.challenge != null ||
          next == Stage.edit && after.editRevision != result['revision'])
        _deny();
    case 'profile':
      requireStep(Stage.pair, c.flow!);
    case 'register':
      requireStep(
        state == 'pending' ? Stage.approval : Stage.registered,
        c.flow!,
      );
    case 'approval':
      requireStep(Stage.registered, c.flow!);
    case 'changeIdentity':
      if (state != 'committed' || !after.cleared) _deny();
    case 'createQR':
      requireStep(Stage.qr, result['challenge_id'] as String);
      if (after.binding != r.reservation.fields['binding']) _deny();
    case 'claimQR':
      requireStep(Stage.pin, c.challenge!);
    case 'approveQR':
      if (state !=
              (c.accept! ? r.vocabulary.accepted : r.vocabulary.declined) ||
          !sameStep(after.step, before.step) ||
          !readable(after, c.actor))
        _deny();
    case 'cancelAuth':
      if (!cancellationAcknowledged(r.vocabulary, state) || !after.cleared)
        _deny();
    default:
      _deny();
  }
}
