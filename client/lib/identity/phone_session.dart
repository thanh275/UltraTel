import 'package:firebase_auth/firebase_auth.dart';

import 'mobile_firebase.dart';

final class PhoneSession {
  static bool _busy = false;

  static Future<String> prove(
    MobileFirebase firebase,
    String phone,
    PhoneAuthCredential credential,
    bool Function() current,
  ) async {
    if (_busy) throw const FormatException();
    _busy = true;
    try {
      final auth = firebase.auth;
      String? ownedUid;
      String? token;

      bool valid() {
        try {
          return current() && firebase.live;
        } catch (_) {
          return false;
        }
      }

      void check() {
        if (!valid()) throw const FormatException();
      }

      void checkUser(User user, String uid) {
        final installed = auth.currentUser;
        if (user.uid != uid ||
            user.phoneNumber != phone ||
            installed == null ||
            installed.uid != uid ||
            installed.phoneNumber != phone) {
          throw const FormatException();
        }
      }

      if (!const {'AN', 'TA', 'IP', 'PA'}.contains(firebase.platform) ||
          !RegExp(r'^\+[1-9][0-9]{1,14}$').hasMatch(phone)) {
        throw const FormatException();
      }
      try {
        check();
        if (auth.currentUser != null) throw const FormatException();
        final result = await auth.signInWithCredential(credential);
        final user = result.user;
        if (user == null) throw const FormatException();
        final uid = user.uid;
        if (uid.trim().isEmpty) throw const FormatException();
        ownedUid = uid;
        check();
        checkUser(user, uid);
        check();
        checkUser(user, uid);
        token = await user.getIdToken(true);
        check();
        checkUser(user, uid);
        if (token == null || token.length > 8192 || token.trim().isEmpty) {
          throw const FormatException();
        }
      } finally {
        final uid = ownedUid;
        if (uid != null) {
          final beforeCleanup = valid();
          if (auth.currentUser?.uid != uid) throw const FormatException();
          await auth.signOut();
          final afterCleanup = valid();
          if (auth.currentUser != null || !beforeCleanup || !afterCleanup) {
            throw const FormatException();
          }
        }
      }
      check();
      if (auth.currentUser != null) throw const FormatException();
      return token;
    } catch (_) {
      throw const FormatException();
    } finally {
      _busy = false;
    }
  }
}
