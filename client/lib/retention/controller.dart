import 'dart:async';

import '../chat/session.dart';

enum PeriodUnit { off, minute, hour, day, month, year }

final class LimitResult {
  final bool committed;
  final int? maximum;
  final PeriodUnit? unit;
  const LimitResult(this.committed, {this.maximum, this.unit});
}

final class RetentionController {
  final ChatSession session;
  final void Function(String?, bool) warning;
  Timer? _timer;
  int _request = 0;
  RetentionController(this.session, this.warning) {
    session.attach(reset);
  }
  static const presets = {
    PeriodUnit.off: [0],
    PeriodUnit.minute: [1, 5, 15, 30],
    PeriodUnit.hour: [1, 6, 12],
    PeriodUnit.day: [1, 3, 7, 15],
    PeriodUnit.month: [1, 3, 6],
    PeriodUnit.year: [1],
  };
  void reset() {
    ++_request;
    _timer?.cancel();
    _timer = null;
    warning(null, false);
  }

  bool _canWrite(String room, int version, String id) =>
      session.open &&
      room.trim().isNotEmpty &&
      version > 0 &&
      id.trim().isNotEmpty;

  Future<bool> changeTimer(
    String room,
    PeriodUnit unit,
    int amount,
    int version,
    String id, {
    required bool canSet,
    required bool vietnamese,
  }) async {
    if (!_canWrite(room, version, id) ||
        !canSet ||
        (unit == PeriodUnit.off ? amount != 0 : amount < 1))
      return false;
    final epoch = session.epoch;
    final request = _request + 1;
    bool current() =>
        session.open && session.epoch == epoch && request == _request;
    reset();
    if (!current() || !_canWrite(room, version, id)) return false;
    LimitResult? decode(Object? value) {
      if (value is LimitResult) return value;
      if (value is! Map<Object?, Object?>) return null;
      final committed = value['committed'];
      if (committed is! bool) return null;
      if (committed) return value.length == 1 ? const LimitResult(true) : null;
      if (value.length != 3) return null;
      final maximum = value['maximum'];
      final name = value['unit'];
      if (maximum is! int ||
          maximum <= 0 ||
          maximum > 9007199254740991 ||
          name is! String) return null;
      for (final unit in PeriodUnit.values) {
        if (unit != PeriodUnit.off && unit.name == name) {
          return LimitResult(false, maximum: maximum, unit: unit);
        }
      }
      return null;
    }

    final result = await session.submit<Object>('retentionPolicy', {
      'id': room,
      'unit': unit.name,
      'amount': amount,
      'revision': version,
    }, id: id);
    if (!current()) return false;
    final r = decode(result);
    if (!current() || r == null) return false;
    if (r.committed) return true;
    final cap = r.maximum;
    final capUnit = r.unit;
    if (cap != null &&
        cap > 0 &&
        capUnit != null &&
        capUnit != PeriodUnit.off) {
      const units = ['', 'phút', 'giờ', 'ngày', 'tháng', 'năm'];
      final text = vietnamese
          ? 'Chỉ được đặt tối đa $cap ${units[capUnit.index]}'
          : 'Maximum: $cap ${capUnit.name}${cap == 1 ? '' : 's'}';
      _timer?.cancel();
      _timer = null;
      warning(text, false);
      if (!current()) return false;
      _timer = Timer(const Duration(seconds: 3), () {
        if (!current()) return;
        _timer = null;
        warning(text, true);
      });
    }
    return false;
  }

  Future<bool> removeMessage(
    String room,
    String message,
    bool both,
    int version,
    String id,
  ) async {
    final epoch = session.epoch;
    final request = _request;
    if (!_canWrite(room, version, id) || message.trim().isEmpty) return false;
    final result = await session.submit<bool>('removeMessage', {
      'id': message,
      'chat': room,
      'visibility': both ? 'all' : 'self',
      'revision': version,
    }, id: id);
    return session.open &&
        session.epoch == epoch &&
        request == _request &&
        result == true;
  }

  Future<bool> clearHistory(
    String room,
    bool both,
    bool dropRow,
    int version,
    String id, {
    required bool confirmed,
  }) async {
    final epoch = session.epoch;
    final request = _request;
    if (!confirmed || !_canWrite(room, version, id)) return false;
    final result = await session.submit<bool>('clearHistory', {
      'id': room,
      'visibility': both ? 'all' : 'self',
      'drop_row': dropRow,
      'revision': version,
    }, id: id);
    return session.open &&
        session.epoch == epoch &&
        request == _request &&
        result == true;
  }
}
