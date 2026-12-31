import 'dart:convert';

import '../chat/session_transfer.dart';

SessionRequest conversationRequest(
  String operation, Map<String, Object> fields, String? key,
) {
  final id = fields['id'];
  if (id is! String || !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(id)) {
    throw const FormatException();
  }
  if (operation == 'chatHeader') {
    if (fields.length != 1 || key != null) throw const FormatException();
    return (
      operation: operation,
      resource: id,
      query: const <String, String>{},
      body: null,
      decode: (Object? json) {
        if (json is! Map<Object?, Object?> || json['chat'] != id ||
            json['can_call'] is! bool ||
            !const {'direct', 'group', 'saved', 'official'}.contains(json['kind'])) {
          throw const FormatException();
        }
        for (final entry in json.entries) {
          final value = entry.value;
          switch (entry.key) {
            case 'chat':
            case 'can_call':
            case 'kind':
              break;
            case 'name':
            case 'avatar':
            case 'last_seen':
              if (value is! String || value.isEmpty) throw const FormatException();
              break;
            case 'online':
              if (value is! bool) throw const FormatException();
              break;
            case 'member_count':
              if (value is! int || value < 1 || value > 9007199254740991) {
                throw const FormatException();
              }
              break;
            default:
              throw const FormatException();
          }
        }
        return Map<String, Object>.unmodifiable(json);
      },
    );
  }
  if (operation == 'setFlags') {
    final action = fields['action'];
    final revision = fields['revision'];
    if (fields.length != 3 || key == null || key.isEmpty ||
        action is! String ||
        !const {'pin', 'unpin', 'read', 'unread', 'mute', 'unmute'}.contains(action) ||
        revision is! int || revision < 0 || revision > 9007199254740990) {
      throw const FormatException();
    }
    return (
      operation: operation,
      resource: id,
      query: const <String, String>{},
      body: jsonEncode({'action': action, 'revision': revision}),
      decode: (Object? json) {
        if (json is! Map<Object?, Object?> || json.length != 2) {
          throw const FormatException();
        }
        final event = json['event_id'];
        final next = json['revision'];
        if (event is! String || event.isEmpty || next is! int || next != revision + 1) {
          throw const FormatException();
        }
        return true;
      },
    );
  }
  throw const FormatException();
}
