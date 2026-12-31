import 'package:firebase_core/firebase_core.dart';

import 'mobile_firebase.dart';
import 'phone_admission.dart';

final class _Lifetime {
  _Lifetime(this._current);

  final bool Function() _current;
  bool _closed = false;
  void Function()? _detach;
  PhoneAdmission? _active;

  bool live() {
    if (_closed) return false;
    try {
      if (!_current()) close();
    } catch (_) {
      close();
    }
    return !_closed;
  }

  void register(void Function() Function(void Function()) watch) {
    final detach = watch(close);
    if (_closed) {
      try {
        detach();
      } catch (_) {}
      throw StateError('Installation unavailable');
    }
    _detach = detach;
  }

  void release(PhoneAdmission specific) {
    if (!identical(_active, specific)) return;
    _active = null;
    try {
      specific.close();
    } catch (_) {}
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final detach = _detach;
    final active = _active;
    _detach = null;
    _active = null;
    try {
      detach?.call();
    } catch (_) {}
    try {
      active?.close();
    } catch (_) {}
  }
}

final class PhoneInstallation {
  PhoneInstallation._(this._firebase, this._lifetime);

  final MobileFirebase _firebase;
  final _Lifetime _lifetime;
  static final _claimed = Expando<bool>();
  bool _acquiring = false;

  static Future<PhoneInstallation> open({
    required String platform,
    required String environment,
    required String project,
    required String appId,
    required FirebaseOptions options,
    required bool Function() current,
    required void Function() Function(void Function()) watch,
  }) async {
    final lifetime = _Lifetime(current);
    try {
      lifetime.register(watch);
      if (!lifetime.live()) throw StateError('Installation unavailable');
      final firebase = await MobileFirebase.open(
        platform: platform,
        environment: environment,
        project: project,
        appId: appId,
        options: options,
        current: lifetime.live,
      );
      final installation = PhoneInstallation._(firebase, lifetime);
      if (!lifetime.live()) throw StateError('Installation unavailable');
      return installation;
    } catch (_) {
      lifetime.close();
      throw StateError('Installation unavailable');
    }
  }

  MobileFirebase get firebase {
    final value = _firebase;
    if (!_lifetime.live()) throw StateError('Installation unavailable');
    return value;
  }

  PhoneAdmission acquire(PhoneAuthority authority) {
    if (_acquiring) throw StateError('Installation unavailable');
    _acquiring = true;
    try {
      if (!_lifetime.live() || _lifetime._active != null ||
          _claimed[authority] == true) {
        throw StateError('Installation unavailable');
      }
      _claimed[authority] = true;
      final admission = PhoneAdmission(_firebase, authority);
      _lifetime._active = admission;
      if (!_lifetime.live()) throw StateError('Installation unavailable');
      return admission;
    } catch (_) {
      throw StateError('Installation unavailable');
    } finally {
      _acquiring = false;
    }
  }

  void release(PhoneAdmission specific) => _lifetime.release(specific);

  void close() => _lifetime.close();
}
