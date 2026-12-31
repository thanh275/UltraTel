import 'dart:async';

import 'package:firebase_auth/firebase_auth.dart';

import 'mobile_firebase.dart';
import 'phone_session.dart';

enum _Phase { fresh, starting, ready, consuming, closed }

final class PhoneVerification {
  PhoneVerification(this._firebase);

  final MobileFirebase _firebase;
  static PhoneVerification? _owner;
  _Phase _phase = _Phase.fresh;
  bool Function()? _current;
  String? _flow;
  String? _purpose;
  String? _challenge;
  String? _phone;
  String? _verificationId;
  PhoneAuthCredential? _automatic;
  Completer<bool>? _pending;
  bool _claimed = false;

  bool _owns(_Phase phase) => identical(_owner, this) && _phase == phase;

  bool _valid(_Phase phase, {bool signedOut = true}) {
    final current = _current;
    try {
      return _owns(phase) &&
          current != null &&
          current() &&
          _owns(phase) &&
          _firebase.live &&
          _owns(phase) &&
          (!signedOut || _firebase.auth.currentUser == null) &&
          _owns(phase);
    } catch (_) {
      return false;
    }
  }

  void _finish() {
    _phase = _Phase.closed;
    _current = null;
    _flow = null;
    _purpose = null;
    _challenge = null;
    _phone = null;
    _verificationId = null;
    _automatic = null;
    final pending = _pending;
    _pending = null;
    if (pending != null && !pending.isCompleted) pending.complete(false);
  }

  void _release() {
    _finish();
    if (identical(_owner, this)) _owner = null;
  }

  void cancel() {
    if (_phase == _Phase.closed) return;
    if (_phase == _Phase.starting || _phase == _Phase.consuming) {
      _finish();
    } else {
      _release();
    }
  }

  void _event({String? id, PhoneAuthCredential? credential}) {
    final pending = _pending;
    if (!_owns(_Phase.starting) ||
        _claimed ||
        pending == null ||
        pending.isCompleted) {
      return;
    }
    if (id != null && id.trim().isEmpty) return;
    _claimed = true;
    if ((id == null && credential == null) || !_valid(_Phase.starting)) {
      if (!pending.isCompleted) pending.complete(false);
      return;
    }
    _verificationId = id;
    _automatic = credential;
    pending.complete(true);
  }

  Future<void> start({
    required String flow,
    required String purpose,
    required String challenge,
    required String phone,
    required bool Function() current,
  }) async {
    if (_phase != _Phase.fresh) throw const FormatException();
    _phase = _Phase.starting;
    if (_owner != null) {
      _finish();
      throw const FormatException();
    }
    _owner = this;
    try {
      final identifier = RegExp(r'^[A-Za-z0-9_-]{1,96}$');
      if (!const {'AN', 'TA', 'IP', 'PA'}.contains(_firebase.platform) ||
          !const {'signup', 'new_owner', 'change_phone'}.contains(purpose) ||
          !identifier.hasMatch(flow) ||
          !identifier.hasMatch(challenge) ||
          !RegExp(r'^\+[1-9][0-9]{1,14}$').hasMatch(phone)) {
        throw const FormatException();
      }
      _flow = flow;
      _purpose = purpose;
      _challenge = challenge;
      _phone = phone;
      _current = current;
      final pending = Completer<bool>();
      _pending = pending;
      if (!_valid(_Phase.starting)) throw const FormatException();
      try {
        unawaited(
          _firebase.auth.verifyPhoneNumber(
            phoneNumber: phone,
            verificationCompleted: (credential) => _event(credential: credential),
            verificationFailed: (_) => _event(),
            codeSent: (id, _) => _event(id: id),
            codeAutoRetrievalTimeout: (id) => _event(id: id),
          ).then<void>((_) {}, onError: (Object _) => _event()),
        );
      } catch (_) {
        _event();
      }
      final accepted = await pending.future.timeout(
        const Duration(seconds: 70),
        onTimeout: () => false,
      );
      if (!accepted || !_valid(_Phase.starting)) throw const FormatException();
      _pending = null;
      _phase = _Phase.ready;
    } catch (_) {
      _release();
      throw const FormatException();
    }
  }

  Future<String> consume({
    required String flow,
    required String purpose,
    required String challenge,
    required String code,
  }) async {
    if (!_owns(_Phase.ready)) throw const FormatException();
    _phase = _Phase.consuming;
    try {
      if (flow != _flow ||
          purpose != _purpose ||
          challenge != _challenge ||
          !_valid(_Phase.consuming)) {
        throw const FormatException();
      }
      final phone = _phone!;
      final automatic = _automatic;
      final PhoneAuthCredential credential;
      if (automatic != null) {
        credential = automatic;
      } else {
        final id = _verificationId;
        if (id == null || !RegExp(r'^[0-9]{6}$').hasMatch(code)) {
          throw const FormatException();
        }
        credential = PhoneAuthProvider.credential(
          verificationId: id,
          smsCode: code,
        );
      }
      bool guard() => _valid(_Phase.consuming, signedOut: false);
      if (!_valid(_Phase.consuming)) throw const FormatException();
      final proof = await PhoneSession.prove(_firebase, phone, credential, guard);
      if (!_valid(_Phase.consuming)) throw const FormatException();
      return proof;
    } catch (_) {
      throw const FormatException();
    } finally {
      _release();
    }
  }
}
