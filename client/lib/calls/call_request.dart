import 'dart:convert';

// Path, proof, fields, allowed actions.
const _schemas = <String, (String, String, String, String)>{
  'issueCallGrant': ('/v1/calls/grant', 'leg', 'call seat', ''),
  'revokeCallGrant': ('/v1/calls/grant/release', 'leg', 'call seat epoch', ''),
  'reportMedia': ('/v1/calls/quality', 'leg', 'call seat epoch rtt jitter loss kbps', ''),
  'startCall': ('/v1/calls', 'session', 'room mode', ''),
  'answerCall': ('/v1/calls/answer', 'session', 'call revision replace?', ''),
  'declineCall': ('/v1/calls/decline', 'ring', 'call revision', ''),
  'controlCall': ('/v1/calls/control', 'session', 'call revision action',
      'requestVideo acceptVideo rejectVideo audio micOn micOff cameraOn cameraOff'),
  'endCall': ('/v1/calls/end', 'leg', 'call revision seat', ''),
  'getCall': ('/v1/calls/state', 'session', 'call', ''),
  'signalCall': ('/v1/calls/link', 'leg', 'call seat action',
      'connected lost reconnect screenLocked'),
  'callHistory': ('/v1/calls/history', 'session', 'cursor?', ''),
  'deleteCallHistory': ('/v1/calls/history/remove', 'session', 'ids all both through', ''),
  'openCallRoom': ('/v1/rooms', 'session', 'room mode invite', ''),
  'joinCallRoom': ('/v1/rooms/join', 'session', 'call revision replace?', ''),
  'inviteCallRoom': ('/v1/rooms/invite', 'session', 'call revision invite', ''),
  'leaveCallRoom': ('/v1/rooms/leave', 'leg', 'call revision seat', ''),
  'manageCallRoom': ('/v1/rooms/manage', 'session', 'call revision action target?',
      'mute requestMic remove end'),
  'changeRoomMode': ('/v1/rooms/mode', 'session', 'call revision mode', ''),
  'expandCall': ('/v1/rooms/expand', 'session', 'call revision room invite', ''),
  'roomTracks': ('/v1/rooms/tracks', 'session', 'call revision visible', ''),
};

String _identifier(Object? value) {
  if (value is! String || value.isEmpty) throw const FormatException();
  var count = 0;
  for (final rune in value.runes) {
    if (++count > 192 || rune == 0xfffd || rune < 0x20 ||
        (rune >= 0x7f && rune <= 0x9f) ||
        (rune >= 0xd800 && rune <= 0xdfff)) {
      throw const FormatException();
    }
  }
  return value;
}

Object _field(String name, Object? value, String actions) {
  switch (name) {
    case 'ids':
    case 'invite':
    case 'visible':
      final limit = name == 'visible' ? 10 : 500;
      if (value is! List || value.length > limit) throw const FormatException();
      final ids = <String>[];
      final seen = <String>{};
      for (final item in value) {
        final id = _identifier(item);
        if (ids.length >= limit || !seen.add(id)) throw const FormatException();
        ids.add(id);
      }
      return ids;
    case 'all':
    case 'both':
      if (value is! bool) throw const FormatException();
      return value;
    case 'revision':
    case 'seat':
    case 'epoch':
    case 'through':
    case 'rtt':
    case 'jitter':
    case 'loss':
    case 'kbps':
      final positive = name == 'revision' || name == 'seat' ||
          name == 'epoch' || name == 'through';
      if (value is! int || value < (positive ? 1 : 0) ||
          value > 9007199254740991 || (name == 'loss' && value > 1000)) {
        throw const FormatException();
      }
      return value;
    default:
      final text = _identifier(value);
      if ((name == 'mode' && text != 'audio' && text != 'video') ||
          (name == 'action' && !actions.split(' ').contains(text))) {
        throw const FormatException();
      }
      return text;
  }
}

({String path, String body, String proof}) encodeCallRequest(
  String op,
  Map<String, Object> fields,
  String? key,
) {
  final schema = _schemas[op];
  if (schema == null) throw const FormatException();
  if (op == 'getCall' || op == 'callHistory') {
    if (key != null) throw const FormatException();
  } else if (key == null || key.isEmpty || key.length > 192 ||
      key.codeUnits.any((c) => c < 0x21 || c > 0x7e || c == 0x2c)) {
    throw const FormatException();
  }

  final allowed = <String, bool>{};
  for (final token in schema.$3.split(' ')) {
    final optional = token.endsWith('?');
    allowed[optional ? token.substring(0, token.length - 1) : token] = !optional;
  }
  final data = <String, Object>{};
  for (final entry in fields.entries) {
    final name = entry.key;
    if (allowed.remove(name) == null) throw const FormatException();
    data[name] = _field(name, entry.value, schema.$4);
  }
  if (allowed.containsValue(true) ||
      (op == 'manageCallRoom' &&
          data.containsKey('target') != (data['action'] != 'end'))) {
    throw const FormatException();
  }
  final body = jsonEncode(data);
  if (utf8.encode(body).length > (1 << 20)) throw const FormatException();
  return (path: schema.$1, body: body, proof: schema.$2);
}
