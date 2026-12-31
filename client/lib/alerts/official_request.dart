import '../chat/session_transfer.dart';

SessionRequest officialRequest(Map<String, Object> fields, int generation) {
  const maxSafe = 9007199254740991;
  final token = RegExp(r'^[A-Za-z0-9_.-]{1,1024}$');
  final cursor = fields['cursor'];
  if (generation < 1 || generation > maxSafe ||
      fields.isNotEmpty &&
          (fields.length != 1 || cursor is! String || !token.hasMatch(cursor))) {
    throw const FormatException();
  }
  return (
    operation: 'officialFeed',
    resource: null,
    query: <String, String>{if (cursor is String) 'cursor': cursor},
    body: null,
    decode: (Object? json) {
      if (json is! Map<Object?, Object?>) throw const FormatException();
      final current = json['generation'];
      final rows = json['rows'];
      final more = json['more'];
      final next = json['cursor'];
      if (current is! int || current != generation ||
          rows is! List<Object?> || rows.length > 100 ||
          more is! bool || json.length != (more ? 4 : 3) ||
          json.containsKey('cursor') != more ||
          more && (next is! String || !token.hasMatch(next) || next == cursor)) {
        throw const FormatException();
      }
      final refs = <String>{};
      for (final row in rows) {
        if (row is! Map<Object?, Object?> || row.length != 3) {
          throw const FormatException();
        }
        final ref = row['ref'];
        final revision = row['revision'];
        if (ref is! String || !token.hasMatch(ref) || !refs.add(ref) ||
            row['kind'] != 'official' || revision is! int ||
            revision < 1 || revision > maxSafe) {
          throw const FormatException();
        }
      }
      return List<String>.unmodifiable(refs);
    },
  );
}
