import '../access/controller.dart' show Stamp;
import '../runtime.dart' show ProtectedPrivateData;
import 'exchange.dart';

bool isSessionCall(String op) => const <String>{
  'startCall', 'answerCall', 'controlCall', 'getCall', 'callHistory',
  'deleteCallHistory', 'openCallRoom', 'joinCallRoom', 'inviteCallRoom',
  'manageCallRoom', 'changeRoomMode', 'expandCall', 'roomTracks',
}.contains(op);

bool isDeviceCall(String op) => const <String>{
  'issueCallGrant', 'revokeCallGrant', 'reportMedia', 'declineCall',
  'endCall', 'signalCall', 'leaveCallRoom',
}.contains(op);

Future<Object> runSessionCall(
  CallExchange exchange, Stamp scope, ProtectedPrivateData store,
  bool Function() owns, String op, Map<String, Object> fields, String? key,
) async {
  if (!isSessionCall(op)) throw const FormatException();
  try {
    if (!scope.valid || !owns()) throw const FormatException();
    const api = String.fromEnvironment('ULTRATEL_API');
    final origin = Uri.parse(api);
    bool Function()? current;
    CallEvidence sign(String mode, Uri uri, String body, String? requestKey) {
      if (!owns() || mode != 'session' || requestKey != key ||
          uri.origin != origin.origin || !owns()) {
        throw const FormatException();
      }
      final proof = store.proofFor(scope, 'POST', uri, body, key);
      if (!owns() || proof == null || !identical(proof.stamp, scope) ||
          proof.origin.toString() != origin.toString()) {
        throw const FormatException();
      }
      bool live() => owns() && proof.current() && owns();
      if (!live()) throw const FormatException();
      current = live;
      return (credential: proof.bearer, device: proof.proof, current: live);
    }

    if (!owns()) throw const FormatException();
    final result = await exchange.run(op, fields, key, sign);
    if (current?.call() != true) throw const FormatException();
    return result;
  } catch (_) {
    throw const FormatException();
  }
}
