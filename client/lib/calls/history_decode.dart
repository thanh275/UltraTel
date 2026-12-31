import 'history.dart' show HistoryItem, HistoryPage;

Never _invalid() => throw const FormatException();

int _integer(Object? value) {
  if (value is! int || value < 0 || value > 9007199254740991) _invalid();
  return value;
}

String _text(Object? value) {
  if (value is! String || value.isEmpty || value.length > 384) _invalid();
  var count = 0;
  var nonSpace = false;
  for (final rune in value.runes) {
    if (++count > 192 || rune < 0x20 ||
        rune >= 0x7f && rune <= 0x9f ||
        rune >= 0xd800 && rune <= 0xdfff) _invalid();
    if (rune != 0x20 && rune != 0xa0 && rune != 0x1680 &&
        !(rune >= 0x2000 && rune <= 0x200a) &&
        rune != 0x2028 && rune != 0x2029 && rune != 0x202f &&
        rune != 0x205f && rune != 0x3000) nonSpace = true;
  }
  if (!nonSpace) _invalid();
  return value;
}

final _utcPattern = RegExp(
  r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$',
);

DateTime decodeCallUtc(Object? value) {
  if (value is! String || value.length < 20 || value.length > 30) _invalid();
  final match = _utcPattern.firstMatch(value);
  if (match == null || match.end != value.length) _invalid();
  final year = int.parse(match[1]!);
  final month = int.parse(match[2]!);
  final day = int.parse(match[3]!);
  final hour = int.parse(match[4]!);
  final minute = int.parse(match[5]!);
  final second = int.parse(match[6]!);
  if (year == 0 || month < 1 || month > 12 || day < 1 || day > 31 ||
      hour > 23 || minute > 59 || second > 59) _invalid();
  final fraction = (match[7] ?? '').padRight(6, '0');
  final micros = int.parse(fraction.substring(0, 6));
  final at = DateTime.utc(
    year, month, day, hour, minute, second, micros ~/ 1000, micros % 1000,
  );
  if (at.year != year || at.month != month || at.day != day) _invalid();
  return at;
}

HistoryPage decodeHistoryPage(Object? value) {
  if (value is! Map<Object?, Object?>) _invalid();
  final hasCursor = value.containsKey('cursor');
  if (value.length != (hasCursor ? 3 : 2)) _invalid();
  final through = _integer(value['through']);
  final rows = value['items'];
  if (rows is! List<Object?> || rows.length > 100 ||
      hasCursor && rows.length != 100) _invalid();
  final cursor = hasCursor ? _text(value['cursor']) : null;
  final items = <HistoryItem>[];
  final seen = <String>{};
  int? previous;
  for (final row in rows) {
    if (row is! Map<Object?, Object?> || row.length != 10) _invalid();
    final call = _text(row['call']);
    final room = _text(row['room']);
    final label = _text(row['label']);
    final seq = _integer(row['seq']);
    final seconds = _integer(row['seconds']);
    final group = row['group'];
    final mode = _text(row['mode']);
    final direction = _text(row['direction']);
    final status = _text(row['status']);
    if (!seen.add(call) || seq == 0 || seq > through ||
        previous != null && seq >= previous || group is! bool ||
        mode != 'audio' && mode != 'video' ||
        direction != 'in' && direction != 'out' ||
        !const {
          'missed', 'declined', 'cancelled', 'completed',
          'unanswered', 'failed', 'busy',
        }.contains(status)) _invalid();
    final timestamp = row['at'];
    final at = decodeCallUtc(timestamp);
    if (at.year == 1 && at.month == 1 && at.day == 1 &&
        at.hour == 0 && at.minute == 0 && at.second == 0 &&
        !RegExp(r'[1-9]').hasMatch((timestamp as String).substring(19))) {
      _invalid();
    }
    previous = seq;
    items.add(HistoryItem(
      call, room, label, mode, status, direction, seq, seconds, at, group,
    ));
  }
  return HistoryPage(List<HistoryItem>.unmodifiable(items), through, cursor);
}
