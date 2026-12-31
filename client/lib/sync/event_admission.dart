import 'dart:convert';

/// The trusted connection owner reserves a unique operation bound to the exact
/// pinned endpoint, session, generation and subscription. Revocation is terminal.
/// The protected device must atomically verify and spend the operation exactly
/// once in consume(). Ownership of the reservation transfers to EventAdmission.
typedef EventTicket = ({
  String environment,
  String operation,
  String cursor,
  String subscription,
  int generation,
  bool Function() current,
  String Function() consume,
  void Function() release,
});

final class EventAdmission {
  final EventTicket _ticket;
  bool _closed = false;
  bool _checking = false;
  bool _claimed = false;
  bool _opened = false;

  EventAdmission._(this._ticket);

  factory EventAdmission(
    EventTicket ticket,
    String environment,
    String subscription,
  ) {
    final admission = EventAdmission._(ticket);
    if (ticket.environment != environment ||
        !RegExp(r'^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(environment) ||
        ticket.subscription != subscription ||
        (subscription != 'control' && subscription != 'sync') ||
        (subscription == 'control' && ticket.cursor.isNotEmpty) ||
        !RegExp(r'^[A-Za-z0-9_-]{1,96}$').hasMatch(ticket.operation) ||
        !_visible(ticket.cursor, 1024) ||
        ticket.generation < 1 ||
        ticket.generation > 9007199254740991 ||
        !admission.current()) {
      admission.close();
      throw const FormatException();
    }
    return admission;
  }

  static bool _visible(String value, int limit) =>
      value.length <= limit &&
      value.codeUnits.every((unit) => unit >= 0x21 && unit <= 0x7e);

  bool current() {
    if (_closed || _checking) return false;
    _checking = true;
    try {
      if (_ticket.current() && !_closed) return true;
    } catch (_) {
      // A failed lease check is terminal.
    } finally {
      _checking = false;
    }
    close();
    return false;
  }

  /// Returns the single opening frame. The caller must never log or retain it.
  String openFrame() {
    if (_closed || _checking || _claimed) {
      close();
      throw const FormatException();
    }
    _claimed = true;
    try {
      if (!current()) throw const FormatException();
      final proof = _ticket.consume();
      if (!current() || proof.isEmpty || !_visible(proof, 8192)) {
        throw const FormatException();
      }
      final frame = jsonEncode({
        'environment': _ticket.environment,
        'operation': _ticket.operation,
        'cursor': _ticket.cursor,
        'subscription': _ticket.subscription,
        'generation': _ticket.generation,
        'proof': proof,
      });
      if (utf8.encode(frame).length > 12288) throw const FormatException();
      _opened = true;
      return frame;
    } catch (_) {
      close();
      throw const FormatException();
    }
  }

  bool wake(String message) =>
      _opened &&
      current() &&
      message == (_ticket.subscription == 'sync' ? 'refresh' : 'control');

  void close() {
    if (_closed) return;
    _closed = true;
    try {
      _ticket.release();
    } catch (_) {
      // The reservation remains terminal even if release fails.
    }
  }
}
