import 'controller.dart';
import 'mobile_firebase.dart';
import 'phone_verification.dart';

/// Identity, not field equality, distinguishes grants and their callbacks.
final class PhoneTicket {
  PhoneTicket._(this.step, this.challenge, MobileFirebase firebase)
      : platform = firebase.platform,
        project = firebase.project,
        environment = firebase.environment;

  final Step step;
  final String challenge;
  final String platform;
  final String project;
  final String environment;
}

/// Trusted native boundary. All operations are synchronous and fail closed.
abstract interface class PhoneAuthority {
  /// Atomically and durably consume one SMS permit and consent for this exact
  /// new server challenge from a successful EntryLease.commit. Verify the live
  /// SMS step, purpose, installation, signed platform, project, environment and
  /// expiry against trusted time. Reject replay across restarts. Bind the grant
  /// to this ticket and return its verified E.164 number only on success.
  String takeChallenge(PhoneTicket ticket);

  /// Consume an opaque input once, exclusively for this current grant.
  String takeCode(PhoneTicket ticket, String input);

  /// Register the fresh Firebase proof privately under a fresh opaque one-use
  /// ref. reserveEntry must atomically resolve that ref and bind the proof and
  /// exact challenge to checkOTP for this live step, retiring both on any
  /// uncertainty. Never return credentials or previously cached results.
  String sealProof(PhoneTicket ticket, String proof);

  /// Synchronously and idempotently revoke only this ticket, including partial
  /// grants and outstanding refs. An invalidated ticket cannot be revived.
  void invalidate(PhoneTicket ticket);

  /// With no ticket verify the live installation and authority. With a ticket
  /// also recheck its exact binding, consent, trusted expiry and grant or
  /// sealed ref. Return false for retired bindings.
  bool current([PhoneTicket? ticket]);
}

final class _Attempt {
  _Attempt(this.ticket, MobileFirebase firebase)
      : verification = PhoneVerification(firebase);

  final PhoneTicket ticket;
  final PhoneVerification verification;
  String? phone;
  bool ready = false;
}

final class PhoneAdmission {
  PhoneAdmission(this._firebase, this._authority);

  final MobileFirebase _firebase;
  final PhoneAuthority _authority;
  _Attempt? _active;
  _Attempt? _pending;
  bool _busy = false;
  bool _closed = false;

  static final _id = RegExp(r'^[A-Za-z0-9_-]{1,96}$');

  String _purpose(Step step) {
    if (step.next != Stage.sms || !_id.hasMatch(step.flow)) {
      throw const FormatException();
    }
    return switch (step.purpose) {
      Purpose.signup => 'signup',
      Purpose.newOwner => 'new_owner',
      Purpose.phone => 'change_phone',
      _ => throw const FormatException(),
    };
  }

  bool _owns(_Attempt attempt) => !_closed &&
      (identical(_active, attempt) || identical(_pending, attempt));

  bool _live(_Attempt attempt, {bool admitted = true}) =>
      _owns(attempt) &&
      _firebase.live &&
      _owns(attempt) &&
      _authority.current(admitted ? attempt.ticket : null) &&
      _owns(attempt);

  void _require(_Attempt attempt, {bool admitted = true}) {
    if (!_live(attempt, admitted: admitted)) throw const FormatException();
  }

  void _retire(_Attempt attempt) {
    if (identical(_active, attempt)) _active = null;
    if (identical(_pending, attempt)) _pending = null;
    attempt.ready = false;
    attempt.phone = null;
    attempt.verification.cancel();
    _authority.invalidate(attempt.ticket);
  }

  Future<void> startPhone(Step step, String challenge) async {
    if (_closed || _busy) throw const FormatException();
    _busy = true;
    _Attempt? candidate;
    try {
      final purpose = _purpose(step);
      if (!_id.hasMatch(challenge) ||
          !const {'AN', 'TA', 'IP', 'PA'}.contains(_firebase.platform)) {
        throw const FormatException();
      }
      final old = _active;
      if (old != null && old.ticket.challenge == challenge) {
        throw const FormatException();
      }
      final attempt = _Attempt(PhoneTicket._(step, challenge, _firebase), _firebase);
      candidate = attempt;
      _pending = attempt;
      _require(attempt, admitted: false);
      if (old != null &&
          (old.ticket.step.flow != step.flow ||
              old.ticket.step.purpose != step.purpose) &&
          _authority.current(old.ticket)) {
        throw const FormatException();
      }
      _require(attempt, admitted: false);
      final phone = _authority.takeChallenge(attempt.ticket);
      _require(attempt);
      if (!RegExp(r'^\+[1-9][0-9]{1,14}$').hasMatch(phone)) {
        throw const FormatException();
      }
      attempt.phone = phone;
      if (old != null && identical(_active, old)) _retire(old);
      _require(attempt);
      _active = attempt;
      _pending = null;
      await attempt.verification.start(
        flow: step.flow,
        purpose: purpose,
        challenge: challenge,
        phone: phone,
        current: () => identical(_active, attempt) && _live(attempt),
      );
      _require(attempt);
      attempt.ready = true;
    } catch (_) {
      if (candidate != null) {
        try {
          _retire(candidate);
        } catch (_) {}
      }
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }

  Future<({String ref, String challenge})> usePhone(
    Step step,
    String input,
  ) async {
    if (_closed || _busy) throw const FormatException();
    final attempt = _active;
    if (attempt == null || !attempt.ready ||
        attempt.ticket.step.flow != step.flow ||
        attempt.ticket.step.purpose != step.purpose ||
        step.next != Stage.sms) {
      throw const FormatException();
    }
    _busy = true;
    attempt.ready = false;
    try {
      final purpose = _purpose(step);
      final ticket = attempt.ticket;
      final phone = attempt.phone;
      if (input.trim().isEmpty || phone == null) throw const FormatException();
      _require(attempt);
      final code = _authority.takeCode(ticket, input);
      _require(attempt);
      if (code.trim().isEmpty || code == input) throw const FormatException();
      final proof = await attempt.verification.consume(
        flow: step.flow,
        purpose: purpose,
        challenge: ticket.challenge,
        code: code,
      );
      _require(attempt);
      if (proof.trim().isEmpty) throw const FormatException();
      final ref = _authority.sealProof(ticket, proof);
      _require(attempt);
      if (ref.trim().isEmpty || ref != ref.trim() || ref == input ||
          ref == proof || ref == phone || ref == code ||
          ref == ticket.challenge || ref == step.flow) {
        throw const FormatException();
      }
      attempt.phone = null;
      return (ref: ref, challenge: ticket.challenge);
    } catch (_) {
      try {
        _retire(attempt);
      } catch (_) {}
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }

  void _cancel(String? flow) {
    final wasBusy = _busy;
    _busy = true;
    final pending = _pending;
    final active = _active;
    try {
      try {
        if (pending != null &&
            (flow == null || pending.ticket.step.flow == flow)) {
          _retire(pending);
        }
      } finally {
        if (active != null && identical(_active, active) &&
            (flow == null || active.ticket.step.flow == flow)) {
          _retire(active);
        }
      }
    } catch (_) {
      throw const FormatException();
    } finally {
      _busy = wasBusy;
    }
  }

  void cancelPhone(String flow) {
    if (!_id.hasMatch(flow)) throw const FormatException();
    _cancel(flow);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _cancel(null);
  }
}
