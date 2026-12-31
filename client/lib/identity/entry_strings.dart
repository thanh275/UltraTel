import 'controller.dart';
import 'entry_claims.dart';

export 'entry_claims.dart' show entryId;

String entryPurpose(Purpose? purpose) => switch (purpose) {
  Purpose.login => 'login',
  Purpose.signup => 'signup',
  Purpose.newOwner => 'new_owner',
  Purpose.phone => 'change_phone',
  Purpose.email => 'change_email',
  Purpose.openPin => 'change_open',
  Purpose.erasePin => 'change_erase',
  _ => throw const FormatException(),
};

bool registration(Purpose? purpose) =>
    purpose == Purpose.signup || purpose == Purpose.newOwner;

bool editing(Purpose? purpose) => const {
  Purpose.phone,
  Purpose.email,
  Purpose.openPin,
  Purpose.erasePin,
}.contains(purpose);

bool otpStage(Step? step) => switch (step?.next) {
  Stage.sms => registration(step!.purpose) || step.purpose == Purpose.phone,
  Stage.email =>
    registration(step!.purpose) ||
        step.purpose == Purpose.login ||
        editing(step.purpose) && step.purpose != Purpose.phone,
  _ => false,
};

// The signed catalog must describe the protocol of this installed release.
// Check it before reservation and on every live or recovered receipt, even
// when the command (notably cancelAuth) never calls decisionWord.
void requireEntryVocabulary(EntryVocabulary words) {
  if (words.accept != 'approve' ||
      words.decline != 'reject' ||
      words.accepted != 'approved' ||
      words.declined != 'rejected' ||
      words.cancelled != 'cancelled')
    throw const FormatException();
}

String decisionWord(EntryVocabulary words, bool accept) {
  requireEntryVocabulary(words);
  return accept ? words.accept : words.decline;
}

bool cancellationAcknowledged(EntryVocabulary words, Object? state) {
  requireEntryVocabulary(words);
  return state == 'cancelled';
}

/// An empty list starts linking. Approval and QR polling use an empty,
/// sealed intent. An email input can name a destination or carry a code.
/// The protected vault must disambiguate the two when consuming the ref.
bool entryInput(EntryImage image, Stage stage, List<String> fields) {
  if (!image.canonicalIds ||
      fields.length > 2 ||
      fields.any(
        (s) =>
            s.length > 512 ||
            s.runes.length > 256 ||
            s.runes.any(
              (c) =>
                  c < 32 ||
                  (c >= 127 && c <= 159) ||
                  (c >= 0xd800 && c <= 0xdfff),
            ),
      ))
    return false;
  final step = image.step;
  if (stage != (step?.next ?? Stage.number)) return false;
  final all = fields.every((value) => value.trim().isNotEmpty);
  return switch (stage) {
    Stage.number =>
      fields.isEmpty
          ? const {'MC', 'WN', 'WB'}.contains(image.device.platform)
          : all,
    Stage.sms =>
      fields.length == 1 && RegExp(r'^[0-9]{6}$').hasMatch(fields.single),
    Stage.email || Stage.edit => fields.length == 1 && all,
    Stage.profile =>
      fields.length == 2 &&
          all &&
          RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(fields.last.trim()),
    Stage.qr || Stage.approval =>
      fields.isEmpty || fields.length == 1 && fields.single.isEmpty,
    _ => false,
  };
}
