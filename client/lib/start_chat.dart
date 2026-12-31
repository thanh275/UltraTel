import 'dart:async' show Completer, TimeoutException;

import 'package:flutter/widgets.dart' show WidgetsFlutterBinding;

import 'active_bundle.dart' show ActiveBundle;
import 'alerts/mobile_wake.dart' show WakeAuthority, MobileWake;
import 'identity/phone_install.dart' show PhoneInstallation;
import 'installed_release.dart' show InstalledRelease, ReleasePins;
import 'main.dart' as client show main;
import 'native_chat.dart' show startNativeChat;
import 'shell/lifecycle.dart' show platformCode;
import 'signed_mobile.dart' show SignedMobile;
import 'signed_workspace.dart' show SignedWorkspace;
import 'sync/events.dart' show EventAuthority, EventClient;
import 'workspace_entry.dart' show startWorkspaceChat;

/// The provisioned owner independently authenticates each ticket, bundle and
/// callback throughout its lifetime. close() retires the native issuers.
abstract interface class ChatRelease implements InstalledRelease {
  EventAuthority events(Object ticket, ActiveBundle bundle);

  /// Trusted lifecycle authority for this exact ticket and bundle only.
  /// Enforce freshness and revocation through every callback and commit.
  /// Wake callbacks never grant UI rights.
  WakeAuthority wake(Object ticket, ActiveBundle bundle);
}

bool _started = false;

void _safe(void Function() action) {
  try {
    action();
  } catch (_) {}
}

Future<void> startSignedChat(ChatRelease release, {required Duration limit}) async {
  if (_started) throw StateError('Already started');
  _started = true;

  var closed = false;
  var handedOff = false;
  void Function()? detach;
  PhoneInstallation? installation;
  final stopped = Completer<void>();
  final services = Map<Object, void Function()>.identity();
  final authorities = Expando<bool>();

  void close() {
    if (closed) return;
    closed = true;
    stopped.complete();
    final unwatch = detach;
    detach = null;
    if (unwatch != null) _safe(unwatch);
    for (final stop in services.values.toList()) {
      _safe(stop);
    }
    final phone = installation;
    installation = null;
    if (phone != null) _safe(phone.close);
    _safe(release.close);
  }

  try {
    final binding = WidgetsFlutterBinding.ensureInitialized();
    final view = binding.platformDispatcher.views.single;
    final size = view.physicalSize;
    final ratio = view.devicePixelRatio;
    if (!size.width.isFinite || !size.height.isFinite ||
        size.width <= 0 || size.height <= 0 ||
        !ratio.isFinite || ratio <= 0 || limit <= Duration.zero) {
      throw StateError('Unavailable');
    }
    final shortest = size.shortestSide / ratio;
    if (!shortest.isFinite || shortest <= 0) throw StateError('Unavailable');
    final platform = platformCode(shortest);
    final mobilePlatform = const {'IP', 'AN', 'TA', 'PA'}.contains(platform);
    final pins = ReleasePins(release, platform);

    void check() {
      if (closed || !pins.current() || closed) {
        close();
        throw StateError('Unavailable');
      }
    }

    check();
    final unwatch = release.watch(close);
    if (closed) {
      _safe(unwatch);
      throw StateError('Unavailable');
    }
    detach = unwatch;
    check();

    if (mobilePlatform) {
      final opening = pins.openPhone().then<void>((phone) {
        if (closed) {
          if (phone != null) _safe(phone.close);
          return;
        }
        installation = phone;
        check();
      });
      opening.ignore();
      check();
      await Future.any<void>([opening, stopped.future]).timeout(
        limit,
        onTimeout: () {
          close();
          throw TimeoutException('Unavailable');
        },
      );
    }
    check();

    void Function() start(Object ticket, ActiveBundle bundle) {
      check();
      if (services.containsKey(ticket)) throw StateError('Unavailable');
      EventClient? events;
      WakeAuthority? acquiring;
      MobileWake? wake;
      void Function()? detachWake;
      var retired = false;

      void stop() {
        if (!retired) {
          retired = true;
          services.remove(ticket);
        }
        final remove = detachWake;
        detachWake = null;
        final mobile = wake;
        wake = null;
        final pending = acquiring;
        acquiring = null;
        final active = events;
        events = null;
        if (remove != null) _safe(remove);
        if (mobile != null) _safe(mobile.close);
        if (pending != null) _safe(pending.retire);
        if (active != null) _safe(active.close);
      }

      void checkTicket() {
        check();
        if (retired || !bundle.device.entryCurrent()) {
          throw StateError('Unavailable');
        }
        check();
        if (retired) throw StateError('Unavailable');
      }

      services[ticket] = stop;
      try {
        checkTicket();
        final authority = release.events(ticket, bundle);
        checkTicket();
        if (authorities[authority] == true) throw StateError('Unavailable');
        authorities[authority] = true;
        final active = EventClient(authority, pins.origin, pins.environment);
        events = active;
        checkTicket();
        active.start();
        checkTicket();
        if (mobilePlatform) {
          final firebase = installation!.firebase;
          checkTicket();
          if (firebase.platform != platform ||
              firebase.environment != pins.environment ||
              firebase.project != 'ultratel-app' || !firebase.live) {
            throw StateError('Unavailable');
          }
          checkTicket();
          final owner = release.wake(ticket, bundle);
          if (authorities[owner] == true) throw StateError('Unavailable');
          authorities[owner] = true;
          acquiring = owner;
          checkTicket();
          final mobile = MobileWake(firebase, owner);
          wake = mobile;
          acquiring = null;
          checkTicket();
          detachWake = bundle.data.attachWake(mobile);
          checkTicket();
          mobile.start();
          checkTicket();
          if (!mobile.active) throw StateError('Unavailable');
        }
        return stop;
      } catch (_) {
        stop();
        rethrow;
      }
    }

    check();
    if (platform == 'IP' || platform == 'AN') {
      final source = SignedMobile(pins.phoneIssuer!, installation!, start);
      check();
      handedOff = true;
      final launching = startNativeChat(source, limit: limit);
      launching.ignore();
      check();
      await launching;
      check();
    } else {
      final source = SignedWorkspace(pins.workspaceIssuer!, installation, start);
      check();
      handedOff = true;
      startWorkspaceChat(source);
      check();
    }
  } catch (_) {
    close();
    if (!handedOff) client.main();
  }
}
