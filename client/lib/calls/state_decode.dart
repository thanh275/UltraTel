import 'dart:convert';

import 'controller.dart' show CallState, Participant;

Never _invalid() => throw const FormatException('Invalid call response');

Map<Object?, Object?> _object(Object? value, Set<String> allowed) {
  if (value is! Map<Object?, Object?> ||
      value.keys.any((key) => key is! String || !allowed.contains(key))) {
    _invalid();
  }
  return value;
}

int _positiveInt(Object? value) {
  if (value is! int || value < 1 || value > 9007199254740991) {
    _invalid();
  }
  return value;
}

String _text(Object? value) {
  if (value is! String ||
      value.runes.length > 192 ||
      RegExp(r'[\x00-\x1f\x7f-\x9f]').hasMatch(value) ||
      !RegExp(r'[^\x20\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]').hasMatch(value)) {
    _invalid();
  }
  final prefixed = 'x$value';
  if (utf8.decode(utf8.encode(prefixed)) != prefixed) _invalid();
  return value;
}

int decodeCallRevision(Object? value) {
  final data = _object(value, const {'revision'});
  return _positiveInt(data['revision']);
}

CallState decodeCallState(Object? value, {String? call, String? room}) {
  final data = _object(value, const {
    'call', 'room', 'mode', 'phase', 'revision', 'seat', 'group',
    'requester', 'participants',
  });
  final callId = _text(data['call']);
  final roomId = _text(data['room']);
  final mode = data['mode'];
  final phase = data['phase'];
  final group = data['group'];
  final entries = data['participants'];
  if ((call != null && call != callId) ||
      (room != null && room != roomId) ||
      mode is! String ||
      (mode != 'audio' && mode != 'video') ||
      phase is! String ||
      !const {'ringing', 'connecting', 'active', 'reconnecting', 'ended'}
          .contains(phase) ||
      group is! bool ||
      entries is! List<Object?>) {
    _invalid();
  }
  final revision = _positiveInt(data['revision']);
  final seat = data.containsKey('seat') ? _positiveInt(data['seat']) : 0;
  final requester = data.containsKey('requester')
      ? _text(data['requester'])
      : null;
  final limit = group ? (mode == 'video' ? 10 : 20) : 2;
  if (entries.length > limit ||
      (seat == 0 && (entries.isNotEmpty || requester != null))) {
    _invalid();
  }
  final ids = <String>{};
  final participants = <Participant>[];
  for (final entry in entries) {
    final item = _object(entry, const {'id', 'role', 'mic', 'camera'});
    final id = _text(item['id']);
    final role = item['role'];
    final mic = item['mic'];
    final camera = item['camera'];
    if (!ids.add(id) ||
        role is! String ||
        !const {'owner', 'deputy', 'member', 'caller', 'peer'}.contains(role) ||
        mic is! bool ||
        camera is! bool) {
      _invalid();
    }
    participants.add(Participant(id, role, mic, camera));
  }
  if (requester != null && !ids.contains(requester)) _invalid();
  return CallState(
    callId,
    roomId,
    mode,
    phase,
    revision,
    seat,
    group,
    requester: requester,
    participants: List<Participant>.unmodifiable(participants),
  );
}
