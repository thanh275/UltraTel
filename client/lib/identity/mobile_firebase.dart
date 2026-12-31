import 'package:firebase_auth/firebase_auth.dart';
import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:flutter/foundation.dart';

final class MobileFirebase {
  MobileFirebase._(
    this.platform,
    this.environment,
    this.project,
    this.auth,
    this.messaging,
    this._current,
  );

  final String platform;
  final String environment;
  final String project;
  final FirebaseAuth auth;
  final FirebaseMessaging messaging;
  final bool Function() _current;

  static bool _opening = false;

  bool get live {
    try {
      return _current();
    } catch (_) {
      return false;
    }
  }

  static Future<MobileFirebase> open({
    required String platform,
    required String environment,
    required String project,
    required String appId,
    required FirebaseOptions options,
    required bool Function() current,
  }) async {
    if (_opening) throw StateError('Firebase unavailable');
    _opening = true;
    try {
      void check() {
        if (!current()) throw StateError('Firebase unavailable');
      }

      check();
      final ios = platform == 'IP' || platform == 'PA';
      final android = platform == 'AN' || platform == 'TA';
      if (kIsWeb ||
          (!ios && !android) ||
          defaultTargetPlatform !=
              (ios ? TargetPlatform.iOS : TargetPlatform.android) ||
          environment.trim().isEmpty ||
          environment != environment.trim() ||
          !RegExp(r'^[a-z][a-z0-9-]{4,28}[a-z0-9]$').hasMatch(project)) {
        throw StateError('Firebase unavailable');
      }
      final match = RegExp(
        r'^1:([0-9]+):(ios|android):[0-9a-f]+$',
      ).firstMatch(appId);
      if (match == null || match.group(2) != (ios ? 'ios' : 'android')) {
        throw StateError('Firebase unavailable');
      }

      void validate(FirebaseOptions effective) {
        if (effective.projectId != project ||
            effective.appId != appId ||
            effective.messagingSenderId != match.group(1) ||
            effective.apiKey.trim().isEmpty ||
            effective.apiKey != options.apiKey ||
            (ios && effective.iosBundleId != 'app.ultratel.client')) {
          throw StateError('Firebase unavailable');
        }
      }

      validate(options);
      check();
      for (final existing in Firebase.apps) {
        if (existing.name == '[DEFAULT]') validate(existing.options);
      }
      check();
      final app = await Firebase.initializeApp(options: options);
      check();
      if (app.name != '[DEFAULT]') throw StateError('Firebase unavailable');
      validate(app.options);
      check();
      final auth = FirebaseAuth.instanceFor(app: app);
      final messaging = FirebaseMessaging.instance;
      check();
      await messaging.setAutoInitEnabled(false);
      check();
      return MobileFirebase._(
        platform,
        environment,
        project,
        auth,
        messaging,
        current,
      );
    } catch (_) {
      throw StateError('Firebase unavailable');
    } finally {
      _opening = false;
    }
  }
}
