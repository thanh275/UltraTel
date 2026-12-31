import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../chat/m4.dart';
import '../access/controller.dart';
import 'native.dart' if (dart.library.js_interop) 'web.dart' as host;

enum Effect { nothing, lock, foreground, exit }

final class Lifecycle {
  final String platform;
  Lifecycle(this.platform);
  bool get web => platform == 'WB';
  bool get desktop => platform == 'MC' || platform == 'WN';
  bool screenSecured = false,
      covered = false,
      exited = false,
      noBus = false,
      online = true,
      needsGate = false;
  int epoch = 0;
  final Stopwatch _idle = Stopwatch()..start();
  DateTime _last = DateTime.now().toUtc();
  // Q145 / 2B: a new or malformed preference must not inherit the last device's timer.
  static const defaultMinutes = 5;
  static const choices = [1, 5, 15, 30];
  int minutes = defaultMinutes;
  bool _expired = false;
  void applyIdle(int value) {
    _checkExpiry();
    minutes = choices.contains(value) ? value : defaultMinutes;
  }

  void _checkExpiry() {
    if (!web || _expired) return;
    final d = DateTime.now().toUtc().difference(_last);
    if (d.isNegative ||
        d.inMinutes >= minutes ||
        _idle.elapsed.inMinutes >= minutes) {
      _expired = true;
    }
  }

  bool get expired {
    _checkExpiry();
    return _expired;
  }

  void touch() {
    if (!covered && !expired) reset();
  }

  void reset() {
    _expired = false;
    _last = DateTime.now().toUtc();
    _idle.reset();
  }

  Effect handleLifecycle(String event, M4Client? client) {
    if (exited) return Effect.nothing;
    if (event == 'noBus') {
      noBus = true;
      event = 'lock';
    }
    if (event == 'online') {
      if (online) return Effect.nothing;
      online = true;
      return covered ? Effect.nothing : Effect.foreground;
    }
    if (event == 'tick') {
      if (!expired || needsGate) return Effect.nothing;
      event = 'idle';
    }
    // Q129 / 1A: a hidden document is ambiguous, not proof of a tab switch.
    // Use the ordinary background interrupt, never an administrative lock.
    if (event == 'obscured' && web) {
      if (covered) return Effect.nothing;
      event = 'hidden';
    }
    if (event == 'visible') {
      if (!covered) return Effect.nothing;
      covered = false;
      screenSecured = false;
      ++epoch;
      if (!needsGate) client?.security(Signal.background);
      needsGate = true;
      return Effect.foreground;
    }
    if (!{
      'hidden',
      'minimized',
      'screenLock',
      'closed',
      'quit',
      'lock',
      'offline',
      'otherLogout',
      'otherLock',
      'logout',
      'idle',
    }.contains(event))
      return Effect.nothing;
    final hard = event == 'quit' || event == 'logout' || event == 'otherLogout';
    if (event == 'offline') online = false;
    if (event == 'screenLock') screenSecured = true;
    if ({'hidden', 'minimized', 'screenLock', 'closed', 'quit'}.contains(event))
      covered = true;
    ++epoch;
    needsGate = true;
    exited = event == 'quit';
    // Manual lock must not invoke Signal.lock, which denotes an administrative ban.
    try {
      if (hard)
        client?.calls.revoke();
      else if (event != 'offline')
        client?.calls.lifecycle(
          hidden: covered,
          locked: web || screenSecured || !covered,
        );
    } finally {
      if (event == 'offline' || hard || client == null)
        client?.security(
          event == 'offline'
              ? Signal.networkLost
              : hard && !exited
              ? Signal.logout
              : Signal.background,
        );
    }
    if (web && {'lock', 'logout', 'closed', 'idle'}.contains(event))
      host.broadcast(event == 'logout' ? 'logout' : 'lock');
    return exited ? Effect.exit : Effect.lock;
  }
}

String platformCode(double shortest) {
  if (kIsWeb) return 'WB';
  return switch (defaultTargetPlatform) {
    TargetPlatform.iOS => shortest >= 600 ? 'PA' : 'IP',
    TargetPlatform.android => shortest >= 600 ? 'TA' : 'AN',
    TargetPlatform.macOS => 'MC',
    TargetPlatform.windows => 'WN',
    _ => 'unsupported',
  };
}

String? commandFor(
  KeyEvent event, {
  required String platform,
  required bool editing,
  required bool composer,
  required bool composing,
  required bool empty,
  required bool selected,
}) {
  if (event is! KeyDownEvent || event.synthesized || composing) return null;
  final kb = HardwareKeyboard.instance,
      k = event.logicalKey,
      shift = kb.isShiftPressed;
  if (kb.isAltPressed || kb.isMetaPressed && kb.isControlPressed) return null;
  if (k == LogicalKeyboardKey.escape &&
      !shift &&
      !kb.isControlPressed &&
      !kb.isMetaPressed)
    return 'back';
  if (platform != 'WN' && platform != 'MC') return null;
  if (platform == 'MC' ? kb.isMetaPressed : kb.isControlPressed) {
    if (k == LogicalKeyboardKey.keyL && !shift) return 'lock';
    if (composer &&
        k == LogicalKeyboardKey.keyV &&
        !shift &&
        ClipboardStatusCache.hasImage)
      return 'paste';
    if (editing) return null;
    if (k == LogicalKeyboardKey.keyF && !shift) return 'search';
    if (k == LogicalKeyboardKey.keyN) return shift ? 'group' : 'new';
    if (selected && k == LogicalKeyboardKey.keyC && !shift) return 'copy';
    return null;
  }
  if (kb.isMetaPressed || kb.isControlPressed || !composer || shift)
    return null;
  if (k == LogicalKeyboardKey.enter || k == LogicalKeyboardKey.numpadEnter)
    return 'send';
  if (k == LogicalKeyboardKey.arrowUp && empty) return 'edit';
  return null;
}

abstract final class ClipboardStatusCache {
  static bool hasImage = false;
}
