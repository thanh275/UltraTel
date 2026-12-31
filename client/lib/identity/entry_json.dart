import 'dart:convert';

Map<String, Object> readEntryJson(String text) {
  try {
    if (text.length > 65536 || utf8.encode(text).length > 65536) {
      throw const FormatException();
    }
    for (final scalar in text.runes) {
      if (scalar >= 0xd800 && scalar <= 0xdfff) {
        throw const FormatException();
      }
    }

    var index = 0;
    void skipWhitespace() {
      while (index < text.length) {
        final c = text.codeUnitAt(index);
        if (c != 0x20 && c != 0x09 && c != 0x0a && c != 0x0d) break;
        index++;
      }
    }

    bool take(int c) {
      if (index >= text.length || text.codeUnitAt(index) != c) return false;
      index++;
      return true;
    }

    String readString() {
      final start = index;
      if (!take(0x22)) throw const FormatException();
      while (index < text.length) {
        final c = text.codeUnitAt(index++);
        if (c == 0x5c) {
          if (index >= text.length) throw const FormatException();
          index++;
        } else if (c == 0x22) {
          final value = jsonDecode(text.substring(start, index)) as String;
          for (final scalar in value.runes) {
            if (scalar < 0x20 ||
                (scalar >= 0x7f && scalar <= 0x9f) ||
                (scalar >= 0xd800 && scalar <= 0xdfff)) {
              throw const FormatException();
            }
          }
          return value;
        }
      }
      throw const FormatException();
    }

    int readInteger() {
      final start = index;
      if (index >= text.length || text.codeUnitAt(index) == 0x30) {
        throw const FormatException();
      }
      while (index < text.length) {
        final c = text.codeUnitAt(index);
        if (c < 0x30 || c > 0x39) break;
        if (++index - start > 16) throw const FormatException();
      }
      if (index == start) throw const FormatException();
      final value = int.parse(text.substring(start, index), radix: 10);
      if (value > 9007199254740991) throw const FormatException();
      return value;
    }

    final result = <String, Object>{};
    skipWhitespace();
    if (!take(0x7b)) throw const FormatException();
    while (true) {
      if (result.length >= 16) throw const FormatException();
      skipWhitespace();
      final key = readString();
      if (result.containsKey(key)) throw const FormatException();
      skipWhitespace();
      if (!take(0x3a)) throw const FormatException();
      skipWhitespace();
      result[key] = index < text.length && text.codeUnitAt(index) == 0x22
          ? readString()
          : readInteger();
      skipWhitespace();
      if (take(0x7d)) break;
      if (!take(0x2c)) throw const FormatException();
    }
    skipWhitespace();
    if (index != text.length) throw const FormatException();
    return Map<String, Object>.unmodifiable(result);
  } catch (_) {
    throw const FormatException();
  }
}
