import 'dart:convert';

import '../runtime.dart';
import '../access/controller.dart';
import '../shell/policy.dart';

mixin ReceiptLookup implements ProtectedPrivateData {
  bool _lookupBusy = false;

  // Native returns the authenticated immutable sendMessage journal for stamp.
  Future<List<({String key, String body})>> pendingSends(Stamp stamp);

  // Native atomically checks live scope and the exact pending key and body.
  bool storeReceipt(Stamp stamp, String key, String originalBody,
      Map<String, Object> receipt);

  Never _rejectLookup() => throw StateError('Receipt lookup failed');

  static final _sentAt = RegExp(
    r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-5][0-9])(?:\.[0-9]{1,9})?Z$',
  );

  bool _validSentAt(String value) {
    final match = _sentAt.firstMatch(value);
    if (match == null || match.end != value.length) return false;
    final year = int.parse(match[1]!);
    final month = int.parse(match[2]!);
    final day = int.parse(match[3]!);
    if (year == 0 || int.parse(match[4]!) > 23 || int.parse(match[5]!) > 59) {
      return false;
    }
    final date = DateTime.utc(year, month, day);
    return date.year == year && date.month == month && date.day == day;
  }

  Map<String, Object> _receipt(Object? data) {
    if (data is! Map<String, dynamic> || data.length != 5) _rejectLookup();
    final message = data['message_id'];
    final event = data['event_id'];
    final seq = data['seq'];
    final revision = data['revision'];
    final sentAt = data['sent_at'];
    if (message is! String || message.isEmpty || event is! String || event.isEmpty ||
        seq is! int || seq <= 0 || seq > 9007199254740991 ||
        revision is! int || revision <= 0 || revision > 9007199254740991 ||
        sentAt is! String || !_validSentAt(sentAt)) {
      _rejectLookup();
    }
    return Map<String, Object>.unmodifiable({
      'message_id': message,
      'event_id': event,
      'seq': seq,
      'revision': revision,
      'sent_at': sentAt,
    });
  }

  @override
  Future<void> reconcileSends(Stamp stamp, bool Function() current) async {
    if (_lookupBusy) _rejectLookup();
    _lookupBusy = true;
    try {
      const api = String.fromEnvironment('ULTRATEL_API');
      final origin = Uri.tryParse(api);
      if (origin == null || origin.scheme != 'https' || origin.host.isEmpty ||
          origin.port != 443 || origin.userInfo.isNotEmpty ||
          origin.authority.contains('@') || origin.hasQuery || origin.hasFragment ||
          (origin.path != '' && origin.path != '/') ||
          !RegExp(r'^https://(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::443)?/?$')
              .hasMatch(api)) {
        _rejectLookup();
      }
      final uri = origin.replace(path: '/v1/operations/send-status');
      if (!stamp.valid || !current()) _rejectLookup();
      final journal = await pendingSends(stamp);
      if (!current() || journal.length > 8) _rejectLookup();
      final pending = List<({String key, String body})>.unmodifiable(journal);
      final keys = <String>{};
      for (final item in pending) {
        final key = item.key;
        final body = item.body;
        if (key.isEmpty || key.length > 512 ||
            !key.codeUnits.every((v) => v >= 33 && v <= 126) ||
            !keys.add(key) || body.isEmpty || body.length > 1048576) {
          _rejectLookup();
        }
        final bytes = utf8.encode(body);
        if (bytes.length > 1048576 || utf8.decode(bytes) != body) _rejectLookup();
      }
      for (final item in pending) {
        if (!current()) _rejectLookup();
        final proof = proofFor(stamp, 'POST', uri, item.body, item.key) ??
            _rejectLookup();
        var active = true;
        void Function()? cancel;
        bool live() => active && identical(proof.stamp, stamp) &&
            proof.origin.toString() == origin.toString() &&
            current() && proof.current() && current() && active;
        void stop() {
          active = false;
          final callback = cancel;
          cancel = null;
          callback?.call();
        }
        try {
          if (!live()) _rejectLookup();
          final reply = await exchangeM2(
            uri, 'POST', item.body, item.key, proof.bearer, proof.proof, live,
            (callback) {
              if (!live()) {
                callback();
              } else {
                cancel = callback;
              }
            },
          ).timeout(const Duration(seconds: 18), onTimeout: () {
            stop();
            _rejectLookup();
          });
          if (!live() || reply.status != 200) _rejectLookup();
          final receipt = _receipt(reply.json);
          if (!live()) _rejectLookup();
          final stored = storeReceipt(stamp, item.key, item.body, receipt);
          if (!live() || !stored) _rejectLookup();
          active = false;
        } finally {
          if (active) stop();
        }
      }
    } on Exception {
      _rejectLookup();
    } finally {
      _lookupBusy = false;
    }
  }
}
