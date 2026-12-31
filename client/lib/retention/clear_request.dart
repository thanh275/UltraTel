import 'dart:convert';

import '../chat/session_transfer.dart';

SessionRequest clearRequest(Map<String, Object> fields, String? key) {
  final id = fields['id'];
  final visibility = fields['visibility'];
  final dropRow = fields['drop_row'];
  final revision = fields['revision'];
  if (fields.length != 4 ||
      id is! String || !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(id) ||
      visibility is! String || !const {'self', 'all'}.contains(visibility) ||
      dropRow is! bool ||
      revision is! int || revision < 1 || revision >= 9007199254740991 ||
      key == null || key.isEmpty || key.length > 512 ||
      !key.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44)) {
    throw const FormatException();
  }
  return (
    operation: 'clearHistory',
    resource: id,
    query: const <String, String>{},
    body: jsonEncode({
      'visibility': visibility,
      'drop_row': dropRow,
      'revision': revision,
    }),
    decode: (Object? json) {
      if (json is! Map<Object?, Object?> || json.length != 2) {
        throw const FormatException();
      }
      final event = json['event_id'];
      final next = json['revision'];
      if (event is! String || event.trim().isEmpty ||
          next is! int || next != revision + 1) {
        throw const FormatException();
      }
      return true;
    },
  );
}
