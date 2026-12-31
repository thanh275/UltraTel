import 'dart:convert';

import 'history_decode.dart';
import 'media_decode.dart';
import 'state_decode.dart';

Object decodeCallResult(String op, String sentBody, Object? value) {
  final body = jsonDecode(sentBody);
  if (body is! Map<String, dynamic>) throw const FormatException();
  final bool? group;
  switch (op) {
    case 'revokeCallGrant':
    case 'declineCall':
    case 'endCall':
    case 'signalCall':
    case 'deleteCallHistory':
    case 'leaveCallRoom':
      return decodeCallRevision(value);
    case 'reportMedia':
      return decodeCallQuality(value);
    case 'issueCallGrant':
      return decodeCallLease(value, body['call'], body['seat']);
    case 'roomTracks':
      return decodeCallTracks(value, List<String>.from(body['visible']));
    case 'callHistory':
      return decodeHistoryPage(value);
    case 'startCall':
    case 'answerCall':
      group = false;
      break;
    case 'openCallRoom':
    case 'joinCallRoom':
    case 'inviteCallRoom':
    case 'manageCallRoom':
    case 'changeRoomMode':
    case 'expandCall':
      group = true;
      break;
    case 'controlCall':
    case 'getCall':
      group = null;
      break;
    default:
      throw const FormatException();
  }
  final state = decodeCallState(
    value,
    call: op == 'expandCall' ? null : body['call'],
    room: body['room'],
  );
  final data = value as Map<Object?, Object?>;
  final revision = body['revision'];
  if ((group != null && data['group'] != group) ||
      (revision is int && data['call'] == body['call'] &&
          (data['revision'] as int) < revision) ||
      (op == 'manageCallRoom' && body['action'] == 'end' &&
          data['phase'] != 'ended')) {
    throw const FormatException();
  }
  return state;
}
