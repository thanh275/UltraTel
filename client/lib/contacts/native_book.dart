import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'controller.dart';

const _channel = MethodChannel('app.ultratel/window');

final class _Attempt {
  final String stamp;
  final permission = Completer<bool>();
  Completer<List<String>>? read;
  bool granted = false;
  Timer? timer;
  void Function(Object?)? reply;

  _Attempt(this.stamp);

  void detach() {
    timer?.cancel();
    timer = null;
    reply = null;
  }

  Future<void> send(String method) async {
    Object? result;
    try {
      result = await _channel.invokeMethod<Object?>(method, stamp);
    } catch (_) {
      result = null;
    }
    reply?.call(result);
  }
}

final class NativeAddressBook implements AddressBook {
  final String platform;
  final bool Function() current;
  _Attempt? _active;
  bool _closed = false;

  NativeAddressBook({required this.platform, required this.current});

  bool get _supported => !kIsWeb && switch (defaultTargetPlatform) {
    TargetPlatform.iOS => platform == 'IP' || platform == 'PA',
    TargetPlatform.android => platform == 'AN' || platform == 'TA',
    _ => false,
  };

  bool _live(_Attempt attempt) {
    if (_closed || !identical(_active, attempt)) return false;
    try {
      return current() && !_closed && identical(_active, attempt) && _supported;
    } catch (_) {
      return false;
    }
  }

  static Future<void> _stopNative(String stamp) async {
    try {
      await _channel.invokeMethod<Object?>('contactsStop', stamp);
    } catch (_) {}
  }

  void _cancel(_Attempt attempt) {
    if (!identical(_active, attempt)) return;
    _active = null;
    attempt.detach();
    attempt.granted = false;
    unawaited(_stopNative(attempt.stamp));
    if (!attempt.permission.isCompleted) attempt.permission.complete(false);
    final read = attempt.read;
    if (read != null && !read.isCompleted) {
      read.completeError(StateError('Contacts unavailable'));
    }
  }

  @override
  void stop() {
    final attempt = _active;
    if (attempt != null) _cancel(attempt);
  }

  void close() {
    _closed = true;
    stop();
  }

  @override
  Future<bool> askPermission() {
    if (_closed || _active != null || !_supported) return Future.value(false);
    final _Attempt attempt;
    try {
      final random = Random.secure();
      final stamp = List.generate(16, (_) =>
          random.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
      attempt = _Attempt(stamp);
    } catch (_) {
      return Future.value(false);
    }
    _active = attempt;
    try {
      if (!_live(attempt) ||
          WidgetsBinding.instance.lifecycleState != AppLifecycleState.resumed) {
        _cancel(attempt);
        return attempt.permission.future;
      }
      attempt.reply = (Object? result) {
        attempt.detach();
        if (!_live(attempt) || result is! bool || !result) {
          _cancel(attempt);
          return;
        }
        attempt.granted = true;
        attempt.permission.complete(true);
      };
      attempt.timer = Timer(const Duration(minutes: 2), () => _cancel(attempt));
      unawaited(attempt.send('contactsAsk'));
    } catch (_) {
      _cancel(attempt);
    }
    return attempt.permission.future;
  }

  @override
  Future<List<String>> normalizedNumbers() {
    final attempt = _active;
    if (attempt == null || !attempt.granted || attempt.read != null) {
      return Future.error(StateError('Contacts unavailable'));
    }
    attempt.granted = false;
    final read = Completer<List<String>>();
    attempt.read = read;
    try {
      if (!_live(attempt)) {
        _cancel(attempt);
        return read.future;
      }
      attempt.reply = (Object? result) {
        attempt.detach();
        try {
          if (!_live(attempt)) throw StateError('Contacts unavailable');
          final numbers = _validate(result);
          if (!_live(attempt)) throw StateError('Contacts unavailable');
          _active = null;
          read.complete(numbers);
        } catch (_) {
          _cancel(attempt);
        }
      };
      attempt.timer = Timer(const Duration(seconds: 30), () => _cancel(attempt));
      unawaited(attempt.send('contactsRead'));
    } catch (_) {
      _cancel(attempt);
    }
    return read.future;
  }

  static List<String> _validate(Object? result) {
    if (result is! List) throw StateError('Contacts unavailable');
    final length = result.length;
    if (length < 0 || length > 5000) throw StateError('Contacts unavailable');
    final numbers = <String>{};
    for (var i = 0; i < length; i++) {
      final Object? value = result[i];
      if (value is! String || value.length < 7 || value.length > 16 ||
          value.codeUnitAt(0) != 43 || value.codeUnitAt(1) < 49 ||
          value.codeUnitAt(1) > 57) {
        throw StateError('Contacts unavailable');
      }
      for (var j = 2; j < value.length; j++) {
        final digit = value.codeUnitAt(j);
        if (digit < 48 || digit > 57) throw StateError('Contacts unavailable');
      }
      if (!numbers.add(value)) throw StateError('Contacts unavailable');
    }
    if (result.length != length) throw StateError('Contacts unavailable');
    return List<String>.unmodifiable(numbers);
  }
}
