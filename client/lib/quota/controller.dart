import '../chat/session.dart';

// @F2c
final class Usage {
  final int used, held, limit, revision;
  const Usage(this.used, this.held, this.limit, this.revision);
  int get free => (limit - used - held).clamp(0, limit);
}

final class Reservation {
  final String reservation, deadline;
  const Reservation(this.reservation, this.deadline);
}

final class SavedCleanupRequired implements Exception {
  const SavedCleanupRequired();
}

final class QuotaController {
  final ChatSession session;
  QuotaController(this.session);
  static const insufficient =
      'Không đủ dung lượng. Hãy tự dọn Tin nhắn đã lưu.';
  Future<Usage?> usage() async {
    final value = await session.submit<Usage>('quotaUsage', {}, write: false);
    if (value == null ||
        value.revision <= 0 ||
        value.used < 0 ||
        value.held < 0 ||
        value.limit < 0) return null;
    return value;
  }

  static bool _validDeadline(String value) {
    final match = RegExp(
      r'^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|\+00:00)$',
    ).firstMatch(value);
    if (match == null) return false;
    final date = DateTime.tryParse(value);
    return date != null &&
        date.isUtc &&
        date.year == int.parse(match[1]!) &&
        date.month == int.parse(match[2]!) &&
        date.day == int.parse(match[3]!);
  }

  Future<Reservation?> reserve(
    String object,
    String kind,
    int bytes,
    String id, {
    required bool Function() current,
  }) async {
    if (object.isEmpty ||
        bytes <= 0 ||
        bytes > 2000000000 ||
        !const {'image', 'video', 'file', 'voice'}.contains(kind))
      return null;
    if (id.isEmpty || !current()) return null;
    final fields = Map<String, Object>.unmodifiable({
      'object': object,
      'kind': kind,
      'bytes': bytes,
    });
    final result = await session.withSession<({Object? value})>((stamp) async {
      if (!stamp.valid || !current()) return (value: null);
      final value = await session.transport.request<Object>(
          stamp, 'reserveSpace', fields, id);
      if (!stamp.valid || !current()) return (value: null);
      return (value: value);
    });
    if (!current()) return null;
    final value = result?.value;
    if (value is Reservation) {
      return value.reservation.isNotEmpty && _validDeadline(value.deadline)
          ? value
          : null;
    }
    if (value is! Map) return null;
    if (value.length == 1 && value['code'] == 'SAVED_CLEANUP_REQUIRED') {
      throw const SavedCleanupRequired();
    }
    if (value.length != 2) return null;
    final reservation = value['reservation'];
    final deadline = value['deadline'];
    if (reservation is! String ||
        reservation.isEmpty ||
        deadline is! String ||
        !_validDeadline(deadline)) return null;
    return Reservation(reservation, deadline);
  }
}
