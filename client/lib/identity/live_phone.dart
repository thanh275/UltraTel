import 'controller.dart';
import 'phone_admission.dart';
import 'live_entry.dart';

typedef SmsRights = ({
  PhoneTicket ticket,
  Object installation,
  DateTime now,
  DateTime expires,
  bool consent,
  int revision,
});

/// claim durably spends the exact permit deposited by the signed sendOTP
/// commit. Code and proof operations are one-use, including across restart.
/// seal stores the fresh Firebase proof only in the protected entry journal.
/// The entry reservation must transfer the proof atomically to its own handle
/// and retire it on uncertainty. revoke cannot affect a transferred operation.
typedef PhonePrimitives = ({
  Object? Function(Object, String, String, String) installation,
  String Function(Object, Object, PhoneTicket) claim,
  SmsRights? Function(Object, Object) rights,
  String Function(Object, Object, String) code,
  String Function(Object, Object, String) seal,
  void Function(Object, Object) revoke,
});

enum _Phase {
  admitting,
  ready,
  opening,
  checking,
  sealing,
  sealed,
  transferring,
}

final class _Attempt {
  _Attempt(this.phone);
  final PhoneTicket phone;
  final Object handle = Object();
  _Phase phase = _Phase.admitting;
  SmsRights? rights;
  String? ref;
}

final class LivePhone implements PhoneAuthority {
  LivePhone(
    this.ticket,
    this.platform,
    this.environment,
    this._current,
    this._native,
  );
  final Object ticket;
  final String platform, environment;
  final bool Function() _current;
  final PhonePrimitives _native;
  // null is fresh, true is claimed, false is permanently invalidated.
  final _seen = Expando<bool>();
  _Attempt? _attempt;
  Object? _installation;
  bool _closed = false, _reading = false, _bound = false, _retiring = false;

  static final _id = RegExp(r'^[A-Za-z0-9_-]{1,96}$');
  static const _project = 'ultratel-app';
  Never _deny() => throw const FormatException();

  bool _base() {
    if (_closed ||
        _retiring ||
        !const {'IP', 'AN', 'PA', 'TA'}.contains(platform) ||
        environment.isEmpty ||
        !_current() ||
        _closed)
      return false;
    final id = _native.installation(ticket, platform, environment, _project);
    if (id == null || _closed || !_current() || _closed) return false;
    _installation ??= id;
    return identical(_installation, id);
  }

  bool _rights(_Attempt a) {
    if (!identical(_attempt, a) || !_base() || !identical(_attempt, a))
      return false;
    final value = _native.rights(ticket, a.handle);
    final prior = a.rights;
    if (value == null ||
        !identical(value.ticket, a.phone) ||
        !identical(value.installation, _installation) ||
        !value.consent ||
        value.revision < 1 ||
        value.revision > 9007199254740991 ||
        !value.expires.isUtc ||
        !value.now.isUtc ||
        !value.now.isBefore(value.expires) ||
        prior != null &&
            (prior.revision != value.revision ||
                value.expires != prior.expires ||
                value.now.isBefore(prior.now)) ||
        !_base() ||
        !identical(_attempt, a))
      return false;
    a.rights = value;
    return true;
  }

  @override
  bool current([PhoneTicket? phone]) {
    if (_closed || _reading || _retiring) return false;
    _reading = true;
    try {
      if (phone == null) return _base();
      final a = _attempt;
      if (a == null ||
          !identical(a.phone, phone) ||
          a.phase == _Phase.admitting ||
          a.phase == _Phase.transferring)
        return false;
      if (_rights(a)) return true;
      _release(a);
      return false;
    } catch (_) {
      final a = _attempt;
      if (a != null && (phone == null || identical(phone, a.phone)))
        _release(a);
      return false;
    } finally {
      _reading = false;
    }
  }

  void _release(_Attempt a) {
    if (!identical(_attempt, a)) return;
    _attempt = null;
    a.ref = null;
    _retiring = true;
    try {
      _native.revoke(ticket, a.handle);
    } catch (_) {
      _closed = true;
      _deny();
    } finally {
      _retiring = false;
    }
  }

  @override
  String takeChallenge(PhoneTicket phone) {
    final step = phone.step;
    if (_seen[phone] != null ||
        _closed ||
        _reading ||
        _retiring ||
        phone.platform != platform ||
        phone.environment != environment ||
        phone.project != _project ||
        !_id.hasMatch(phone.challenge) ||
        !_id.hasMatch(step.flow) ||
        step.next != Stage.sms ||
        !const {
          Purpose.phone,
          Purpose.signup,
          Purpose.newOwner,
        }.contains(step.purpose))
      _deny();
    _seen[phone] = true;
    final old = _attempt;
    if (old != null) {
      if (old.phase != _Phase.ready ||
          step.flow != old.phone.step.flow ||
          step.purpose != old.phone.step.purpose ||
          phone.challenge == old.phone.challenge)
        _deny();
      _release(old);
    }
    // Retiring an old native permit may synchronously invalidate
    // its replacement before the replacement has an attempt.
    if (_seen[phone] != true || _closed || _attempt != null) _deny();
    final a = _Attempt(phone);
    _attempt = a;
    try {
      if (!current() || !identical(_attempt, a) || _seen[phone] != true)
        _deny();
      final number = _native.claim(ticket, a.handle, phone);
      if (!RegExp(r'^\+[1-9][0-9]{1,14}$').hasMatch(number) ||
          !identical(_attempt, a))
        _deny();
      a.phase = _Phase.ready;
      if (!current(phone)) _deny();
      return number;
    } catch (_) {
      _release(a);
      _deny();
    }
  }

  _Attempt _require(PhoneTicket phone, _Phase phase) {
    final a = _attempt;
    if (a == null ||
        !identical(a.phone, phone) ||
        a.phase != phase ||
        !current(phone) ||
        a.phase != phase ||
        !identical(_attempt, a))
      _deny();
    return a;
  }

  @override
  String takeCode(PhoneTicket phone, String input) {
    final a = _require(phone, _Phase.ready);
    a.phase = _Phase.opening;
    try {
      if (input.trim().isEmpty) _deny();
      final digits = _native.code(ticket, a.handle, input);
      if (digits == input ||
          !RegExp(r'^[0-9]{6}$').hasMatch(digits) ||
          !current(phone))
        _deny();
      a.phase = _Phase.checking;
      return digits;
    } catch (_) {
      _release(a);
      _deny();
    }
  }

  @override
  String sealProof(PhoneTicket phone, String proof) {
    final a = _require(phone, _Phase.checking);
    a.phase = _Phase.sealing;
    try {
      if (proof.trim().isEmpty || proof.length > 8192) _deny();
      final ref = _native.seal(ticket, a.handle, proof);
      if (ref.trim().isEmpty ||
          ref.trim() != ref ||
          ref == proof ||
          ref == phone.challenge ||
          ref == phone.step.flow ||
          !current(phone))
        _deny();
      a.ref = ref;
      a.phase = _Phase.sealed;
      return ref;
    } catch (_) {
      _release(a);
      _deny();
    }
  }

  /// PhoneAdmission and LiveEntry share this single challenge. Commit and
  /// signing remain owned by LiveEntry and its authenticated journal.
  EntryPrimitives bindEntry(EntryPrimitives entry) {
    if (_bound || _closed) _deny();
    _bound = true;
    return (
      live: entry.live,
      sign: entry.sign,
      release: entry.release,
      decisionValue: entry.decisionValue,
      watch: entry.watch,
      commit: entry.commit,
      reserve: (owner, handle, cmd, digits) {
        if (!identical(owner, ticket) || _closed) _deny();
        final step = cmd.step;
        final a = _attempt;
        final sms = cmd.op == 'checkOTP' && step?.next == Stage.sms;
        if (!sms) {
          if (cmd.ref != null && cmd.ref == a?.ref) _deny();
          return entry.reserve(owner, handle, cmd, digits);
        }
        if (a == null ||
            step == null ||
            cmd.ref == null ||
            cmd.ref != a.ref ||
            step.flow != a.phone.step.flow ||
            step.purpose != a.phone.step.purpose ||
            digits != null)
          _deny();
        _require(a.phone, _Phase.sealed);
        a.phase = _Phase.transferring;
        try {
          final reservation = entry.reserve(owner, handle, cmd, null);
          // The provider owns its input map. Bind one immutable set of primitive
          // values before observing liveness, revoking the old handle or signing.
          final snapshot = <String, Object>{};
          for (final field in reservation.fields.entries) {
            final k = field.key;
            final v = field.value;
            if (snapshot.length >= 6 || snapshot.containsKey(k) || v is! String)
              _deny();
            snapshot[k] = v;
          }
          final fields = Map<String, Object>.unmodifiable(snapshot);
          if (!identical(_attempt, a) ||
              !current() ||
              fields['channel'] != 'sms' ||
              fields['challenge_id'] != a.phone.challenge ||
              fields['flow_id'] != step.flow ||
              fields['proof'] is! String ||
              fields['proof'] == cmd.ref ||
              !entry.live(owner, handle) ||
              !identical(_attempt, a))
            _deny();
          return (key: reservation.key, fields: fields);
        } finally {
          _release(a);
        }
      },
    );
  }

  @override
  void invalidate(PhoneTicket phone) {
    _seen[phone] = false;
    final a = _attempt;
    if (a != null && identical(a.phone, phone)) _release(a);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final a = _attempt;
    if (a != null) _release(a);
  }
}
