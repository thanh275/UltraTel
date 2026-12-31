import 'dart:convert';

abstract final class ObjectFields {
  static const operations = <String>{
    'beginObject',
    'signPart',
    'finishObject',
    'publishAttachment',
    'listMedia',
  };

  static const _max = 9007199254740991;
  static final _controls = RegExp(r'[\x00-\x1f\x7f-\x9f]');
  static final _utc = RegExp(
    r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$',
  );

  static bool _s(Object? value) =>
      value is String && value.trim().isNotEmpty && !_controls.hasMatch(value);

  static bool _t(Object? value) =>
      value is String && _s(value) && value == value.trim() &&
      utf8.encode(value).length <= 192;

  static bool _n(Object? value, [int max = _max]) =>
      value is int && value > 0 && value <= max;

  static bool _deadline(Object? value) {
    if (value is! String || !_utc.hasMatch(value)) return false;
    final date = DateTime.tryParse(value);
    return date != null && date.isUtc &&
        date.toIso8601String().startsWith(value.substring(0, 19)) &&
        date.isAfter(DateTime.now().toUtc());
  }

  static void input(String op, Map<String, Object> v, String? key) {
    if (op == 'listMedia' ? key != null : !_t(key)) {
      throw const FormatException();
    }
    final bytes = v['bytes'];
    final cipherBytes = v['cipherBytes'];
    final offset = v['offset'];
    final valid = switch (op) {
      'beginObject' => v.length == 6 && _t(v['room']) &&
          const {'image', 'video', 'file', 'voice'}.contains(v['kind']) &&
          bytes is int && _n(bytes, 2000000000) &&
          cipherBytes is int && _n(cipherBytes) && cipherBytes > bytes &&
          _n(v['parts'], 10000) && _t(v['reservation']),
      'signPart' => v.length == 4 && _t(v['object']) &&
          _n(v['part'], 10000) && offset is int && offset >= 0 &&
          bytes is int && _n(bytes) && offset <= _max - bytes,
      'finishObject' => v.length == 2 && _t(v['object']) && _t(v['inventory']),
      'publishAttachment' => v.keys.every(const {
          'room', 'version', 'object', 'reservation', 'envelope', 'source', 'album',
        }.contains) && _t(v['room']) && _n(v['version']) && _t(v['object']) &&
          _t(v['reservation']) && _t(v['envelope']) &&
          (!v.containsKey('source') || _t(v['source'])) &&
          (!v.containsKey('album') || _t(v['album'])),
      'listMedia' => v.keys.every(const {'room', 'category', 'cursor'}.contains) &&
          _t(v['room']) &&
          const {'visual', 'file', 'link', 'voice'}.contains(v['category']) &&
          (!v.containsKey('cursor') || _t(v['cursor'])),
      _ => false,
    };
    if (!valid) throw const FormatException();
  }

  static void reply(String op, Map<String, dynamic> v) {
    final valid = switch (op) {
      'beginObject' => v.length == 2 && _s(v['object']) && _deadline(v['deadline']),
      'signPart' => v.length == 2 && _s(v['permit']) && _deadline(v['deadline']),
      'finishObject' => v.length == 2 && _s(v['object']) && _n(v['version']),
      'publishAttachment' => v.length == 3 && _s(v['receipt']) &&
          _s(v['reference']) && _n(v['sequence']),
      'listMedia' => v.keys.every(const {'page', 'next'}.contains) &&
          _s(v['page']) && (!v.containsKey('next') || _s(v['next'])),
      _ => false,
    };
    if (!valid) throw const FormatException();
  }
}
