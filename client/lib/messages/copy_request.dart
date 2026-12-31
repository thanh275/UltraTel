import 'dart:convert';

import '../chat/session_transfer.dart';

bool _positiveSafeInt(Object? value) =>
    value is int && value > 0 && value <= 9007199254740991;

bool _validUtcTimestamp(Object? value) {
  if (value is! String) return false;
  final match = RegExp(
    r'^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$',
  ).firstMatch(value);
  if (match == null) return false;
  final year = int.parse(match[1]!);
  final month = int.parse(match[2]!);
  final day = int.parse(match[3]!);
  final date = DateTime.utc(year, month, day);
  return date.year == year && date.month == month && date.day == day;
}

SessionRequest copyRequest(Map<String, Object> fields, String? key) {
  final identifier = RegExp(r'^[A-Za-z0-9_-]{1,256}$');
  bool validToken(Object? value) => value is String &&
      value.isNotEmpty && value.length <= 512 &&
      value.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);

  final id = fields['id'];
  final chat = fields['chat'];
  final target = fields['target'];
  final revision = fields['revision'];
  final clientId = fields['client_message_id'];
  final envelope = fields['envelope'];
  final showAuthor = fields['show_author'];
  if (fields.length != 7 ||
      id is! String || !identifier.hasMatch(id) ||
      chat is! String || !identifier.hasMatch(chat) ||
      target is! String || !identifier.hasMatch(target) ||
      !_positiveSafeInt(revision) ||
      !validToken(clientId) || key != clientId ||
      !validToken(envelope) || showAuthor is! bool) {
    throw const FormatException();
  }

  return (
    operation: 'copyMessage',
    resource: id,
    query: const <String, String>{},
    body: jsonEncode({
      'chat': chat,
      'target': target,
      'revision': revision,
      'client_message_id': clientId,
      'envelope': envelope,
      'show_author': showAuthor,
    }),
    decode: (Object? json) {
      if (json is! Map || json.length != 5) throw const FormatException();
      final messageId = json['message_id'];
      final eventId = json['event_id'];
      final receiptRevision = json['revision'];
      if (messageId is! String || messageId.isEmpty || messageId == id ||
          eventId is! String || eventId.trim().isEmpty ||
          !_positiveSafeInt(json['seq']) ||
          receiptRevision is! int || receiptRevision != 1 ||
          !_validUtcTimestamp(json['sent_at'])) {
        throw const FormatException();
      }
      return true;
    },
  );
}
