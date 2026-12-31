import 'dart:convert';

import '../chat/session_transfer.dart';
import 'controller.dart' show Preview, GroupReply, GroupsController;

SessionRequest groupRequest(String op, Map<String, Object> fields, String? key) {
  const maxSafe = 9007199254740991;
  Never invalid() => throw const FormatException();
  String clean(Object? value) {
    if (value is! String || value.isEmpty || value.trim() != value ||
        value.codeUnits.any((c) => c < 32 || c == 127)) {
      invalid();
    }
    return value;
  }

  if (op == 'previewGroup') {
    if (key != null) invalid();
  } else {
    clean(key);
  }
  final body = Map<String, Object>.of(fields);
  int version = 0;
  if (op == 'joinGroup' || op == 'groupAction') {
    final v = body['version'];
    if (v is! int || v <= 0 || v >= maxSafe) invalid();
    version = v;
  }
  final Set<String> requiredFields;
  switch (op) {
    case 'createGroup':
      requiredFields = const {'profile'};
    case 'previewGroup':
      requiredFields = const {'group', 'invitation'};
    case 'joinGroup':
      final extra = switch (clean(body['channel'])) {
        'link' || 'qr' || 'share' => 'invitation',
        'contact' || 'phone' || 'username' || 'approve' || 'reject' => 'target',
        _ => invalid(),
      };
      requiredFields = {'group', 'version', 'channel', extra};
    case 'groupAction':
      final extras = switch (clean(body['action'])) {
        'leave' || 'rotate' || 'clear' => const <String>{},
        'mute' => const {'target', 'durationSeconds'},
        'unmute' || 'ban' || 'unban' || 'remove' || 'promote' ||
        'demote' || 'transfer' => const {'target'},
        'rename' || 'avatar' || 'description' || 'pin' || 'timer' =>
          const {'value'},
        'approval' || 'history' => const {'enabled'},
        'policy' => const {'setting', 'enabled'},
        'disband' => const {'confirmed'},
        _ => invalid(),
      };
      requiredFields = {'group', 'version', 'action', ...extras};
    default:
      invalid();
  }
  if (body.length != requiredFields.length) invalid();
  for (final name in requiredFields) {
    final value = body[name];
    switch (name) {
      case 'version':
        break;
      case 'durationSeconds':
        if (value is! int || value < 0 || value > 9223372036) invalid();
      case 'enabled':
        if (value is! bool) invalid();
      case 'confirmed':
        if (value is! bool || !value) invalid();
      case 'setting':
        if (!GroupsController.switches.contains(clean(value))) invalid();
      default:
        clean(value);
    }
  }

  Object decode(Object? json) {
    if (json is! Map || json.length != 2) invalid();
    if (op == 'joinGroup') {
      final state = clean(json['state']);
      if (!const {'joined', 'pending', 'rejected'}.contains(state)) invalid();
      return GroupReply(clean(json['receipt']), state);
    }
    final v = json['version'];
    if (v is! int || v <= 0 || v > maxSafe) invalid();
    if (op == 'previewGroup') return Preview(clean(json['preview']), v);
    if (v != version + 1) invalid();
    final name = op == 'createGroup' ? 'group' : 'receipt';
    return Map<String, Object>.unmodifiable({
      name: clean(json[name]),
      'version': v,
    });
  }

  return (
    operation: op,
    resource: null,
    query: const <String, String>{},
    body: jsonEncode(body),
    decode: decode,
  );
}
