import '../chat/session.dart';

enum MainTab { contacts, calls, chat, settings }

enum ContactAction { add, block }

abstract interface class AddressBook {
  Future<bool> askPermission();
  Future<List<String>> normalizedNumbers();
  void stop();
}

final class ContactsController {
  final ChatSession session;
  final AddressBook book;
  int _request = 0;
  bool _reading = false;
  final Set<String> _notices = {};
  ContactsController(this.session, this.book) {
    session.attach(clear);
  }
  MainTab get initial => MainTab.chat;
  bool prompt({required bool asked, required bool restarted}) =>
      session.open && !asked && !restarted;
  bool _owns(int run, int epoch) => run == _request && epoch == session.epoch;

  bool _current(int run, int epoch) {
    if (!_owns(run, epoch)) return false;
    try {
      return session.open && _owns(run, epoch);
    } catch (_) {
      if (!_owns(run, epoch)) return false;
      rethrow;
    }
  }

  bool _reportable(int run, int epoch) {
    if (!_owns(run, epoch)) return false;
    try {
      return _current(run, epoch);
    } catch (_) {
      // Preserve the original failure, never substitute a second getter error.
      return _owns(run, epoch);
    }
  }

  void clear() {
    _notices.clear();
    invalidateConsent(force: true);
  }

  // Invalidate before calling the device. A sync delta is not permission
  // to read again, and does not reset same-session join deduplication.
  void invalidateConsent({bool force = false}) {
    ++_request;
    final stop = force || _reading;
    _reading = false;
    if (stop) book.stop();
  }

  // The settings and feature entry points own the same address book.
  Future<bool> changeSettings(Future<bool> Function(bool Function()) write) async {
    final retained = session.gate.bindReadTurn();
    final epoch = session.epoch, run = _request + 1;
    invalidateConsent(force: true);
    bool valid() => retained() && _current(run, epoch) && retained();
    if (!valid()) return false;
    _reading = true;
    final accepted = await write(valid);
    return accepted && valid();
  }

  String display(
    String? alias,
    String? deviceName,
    String account,
    bool deviceAllowed,
  ) {
    if (!session.open) return '';
    for (final v in [alias, if (deviceAllowed) deviceName, account]) {
      if (v != null && v.trim().isNotEmpty) return v.trim();
    }
    return '';
  }

  List<ContactAction> actionsForStranger(bool known, bool allowed) =>
      session.open && !known && allowed ? ContactAction.values : const [];
  Future<bool> setConsent(
    bool allow,
    int version,
    String op, {
    required bool restarted,
    required bool explicit,
  }) async {
    if (op.isEmpty || version < 0 || allow && restarted && !explicit) return false;
    final previous = _request, epoch = session.epoch;
    final retained = session.gate.bindReadTurn();
    if (!_current(previous, epoch) || !retained()) return false;
    final run = previous + 1;
    bool current() => retained() && _current(run, epoch) && retained();
    try {
      invalidateConsent(force: true);
    } catch (_) {
      if (!retained() || !_reportable(run, epoch) || !retained()) return false;
      rethrow;
    }
    Future<bool> applyConsent() async {
    if (allow) {
      if (!current()) return false;
      final bool granted;
      try {
        _reading = true;
        granted = await book.askPermission();
      } catch (_) {
        if (!retained() || !_reportable(run, epoch) || !retained()) return false;
        rethrow;
      }
      if (granted != true || !current()) return false;
    }
    if (!current()) return false;
    final int? rev;
    Object? grant;
    try {
      final response = await session.withSession<Object>((stamp) {
        if (!stamp.valid || !_owns(run, epoch) || !retained()) return Future.value(0);
        grant = stamp;
        return session.transport.request<Object>(stamp, 'contactConsent',
            Map<String, Object>.unmodifiable({
              'enabled': allow, 'explicit_settings': explicit, 'revision': version,
            }), op);
      });
      rev = response == null || !current() ? null : ChatSession.m2WriteRevision(response);
    } catch (_) {
      if (!retained() || !_reportable(run, epoch) || !retained()) return false;
      rethrow;
    }
    if (rev == null || rev != version + 1 || rev <= version || !current()) return false;
    if (!allow) return true;
    final List<String> numbers;
    try {
      numbers = await book.normalizedNumbers();
    } catch (_) {
      if (!retained() || !_reportable(run, epoch) || !retained()) return false;
      rethrow;
    }
    if (!current()) return false;
    final List<String> unique;
    try {
      unique = List<String>.unmodifiable(numbers.where((v) => v.isNotEmpty).toSet());
      if (unique.any((v) => v.trim() != v)) return false;
    } catch (_) {
      if (!retained() || !_reportable(run, epoch) || !retained()) return false;
      rethrow;
    }
    if (!current()) return false;
    final int? accepted;
    try {
      final response = await session.withSession<Object>((stamp) {
        if (!identical(stamp, grant) || !_owns(run, epoch) || !retained()) return Future.value(false);
        return session.transport.request<Object>(stamp, 'syncContacts',
            Map<String, Object>.unmodifiable({
              'consent_version': rev, 'numbers': unique,
            }), '$op:sync');
      });
      accepted = response == null || !current() ? null : ChatSession.m2WriteRevision(response);
    } catch (_) {
      if (!retained() || !_reportable(run, epoch) || !retained()) return false;
      rethrow;
    }
    return accepted == rev && current();
    }

    var accepted = false;
    try {
      accepted = await applyConsent();
    } finally {
      if (_request == run && _reading) {
        _reading = false;
        try {
          book.stop();
        } catch (_) {
          accepted = false;
        }
      }
    }
    return accepted && current();
  }

  Future<Map<String, Object>?> lookup(
    String by,
    String selector,
    String op,
  ) async {
    if (op.isEmpty || !{'phone', 'username', 'qr'}.contains(by) || selector.isEmpty) {
      return null;
    }
    final retained = session.gate.bindReadTurn();
    final run = _request, epoch = session.epoch;
    bool owns() => retained() && _owns(run, epoch);
    bool current() => owns() && _current(run, epoch) && owns();
    if (!current()) return null;
    try {
      final result = await session.withSession<Object>((stamp) {
        if (!stamp.valid || !owns()) throw StateError('stale lookup');
        return session.transport.request<Object>(stamp, 'resolveContact',
            Map<String, Object>.unmodifiable({'by': by, 'selector': selector}), op);
      });
      if (result is! Map || !current()) return null;
      final fields = Map<Object?, Object?>.of(result);
      const allowed = {'profile_ref', 'name', 'username', 'phone', 'avatar',
          'bio', 'online', 'last_seen', 'qr'};
      if (!fields.containsKey('profile_ref') || !fields.containsKey('name')) return null;
      final profile = <String, Object>{};
      for (final entry in fields.entries) {
        final key = entry.key, value = entry.value;
        if (key is! String || !allowed.contains(key) || value == null) return null;
        if (key == 'online') {
          if (value is! bool) return null;
        } else {
          if (value is! String || value.isEmpty) return null;
          if (key == 'username' &&
              !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(value)) return null;
        }
        profile[key] = value;
      }
      return current() ? Map<String, Object>.unmodifiable(profile) : null;
    } catch (_) {
      if (!owns() || !_reportable(run, epoch) || !owns()) return null;
      rethrow;
    }
  }

  Future<bool> addContact(
    String peer,
    String by,
    String selector,
    String? aliasRef,
    int revision,
    String op,
  ) async {
    if (peer.isEmpty || op.isEmpty || revision < 0 || aliasRef == '' ||
        !{'phone', 'username', 'qr'}.contains(by) || selector.isEmpty) return false;
    final retained = session.gate.bindReadTurn();
    final run = _request, epoch = session.epoch;
    bool owns() => retained() && _owns(run, epoch);
    bool current() => owns() && _current(run, epoch) && owns();
    if (!current()) return false;
    try {
      final raw = await session.withSession<Object>((stamp) {
        if (!stamp.valid || !owns()) throw StateError('stale contact');
        // id is the path parameter; only the other fields enter the body.
        return session.transport.request<Object>(stamp, 'putContact',
            Map<String, Object>.unmodifiable({
              'id': peer, 'selector': selector, 'by': by, 'revision': revision,
              if (aliasRef != null) 'alias_envelope': aliasRef,
            }), op);
      });
      if (raw == null || !current()) return false;
      final next = ChatSession.m2WriteRevision(raw);
      return next != null && next > revision && next == revision + 1 && current();
    } catch (_) {
      if (!owns() || !_reportable(run, epoch) || !owns()) return false;
      rethrow;
    }
  }

  bool joinNotice(String eventId, String row, void Function(String) upsert) {
    final run = _request, epoch = session.epoch;
    if (!_current(run, epoch) ||
        row.isEmpty ||
        eventId.isEmpty ||
        !_notices.add(eventId))
      return false;
    upsert(row);
    return _current(run, epoch);
  }
}
