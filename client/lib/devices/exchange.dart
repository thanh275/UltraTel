import 'dart:async';
import 'dart:convert';

import '../access/controller.dart';
import '../runtime.dart' show SessionProof;
import '../shell/policy.dart' show exchangeM2;
import 'controller.dart';
import 'wire.dart';

mixin DeviceExchange implements DevicesPort {
  bool _writing = false;

  /// Reserve a unique durable operation ID. Never replay an ambiguous action.
  String reserveDeviceAction(
    Stamp stamp,
    String target,
    int expected,
    Action action,
    String? name,
  );

  SessionProof? signDevice(
    Stamp stamp,
    String method,
    Uri url,
    String? body,
    String? key,
  );

  /// Signal revocation immediately, including during subscription if stale,
  /// so the active transfer is cancelled. Return the unsubscribe callback.
  void Function() watchDevice(Stamp stamp, void Function() revoked);

  @override
  Future<List<Device>> list(Stamp scope) =>
      _exchange(scope, '/v1/devices', decodeDeviceList);

  @override
  Future<void> apply(
    Stamp scope,
    String id,
    int expected,
    Action action,
    String? label,
  ) async {
    final all = action == Action.revokeOthers;
    final self = id == scope.device;
    if (_writing ||
        !scope.valid ||
        all && !self ||
        self && !all && action != Action.rename ||
        !all && expected >= 9007199254740991)
      throw const FormatException();
    _writing = true;
    try {
      encodeDeviceAction('local', id, expected, action, label);
      await _exchange<void>(
        scope,
        '/v1/devices/$id/actions',
        (raw) {
          validateDeviceResult(raw);
          if (raw is! Map<String, Object?> ||
              raw['revision'] != (all ? expected : expected + 1))
            throw const FormatException();
          final state = raw['state'];
          // Pending logins remain revoked after a remote lock or release.
          // The original actor itself is never bumped by revoke_others.
          final reachable = switch (action) {
            Action.revokeOthers => state == 'active',
            Action.revoke => state == 'revoked',
            Action.rename => state == 'active' || !self && state == 'locked',
            Action.lock => state == 'locked' || state == 'revoked',
            Action.release =>
              state == 'active' || state == 'pending' || state == 'revoked',
          };
          if (!reachable) throw const FormatException();
        },
        reserve: () => reserveDeviceAction(scope, id, expected, action, label),
        encode: (key) =>
            jsonEncode(encodeDeviceAction(key, id, expected, action, label)),
      );
    } catch (_) {
      throw const FormatException();
    } finally {
      _writing = false;
    }
  }

  Future<T> _exchange<T>(
    Stamp stamp,
    String path,
    T Function(Object?) decode, {
    String Function()? reserve,
    String Function(String)? encode,
  }) async {
    var active = true;
    void Function()? cancel;
    void Function()? release;

    void invalidate() {
      active = false;
      final abort = cancel;
      cancel = null;
      try {
        abort?.call();
      } catch (_) {}
    }

    void register(void Function() abort) {
      cancel = abort;
      if (!active) invalidate();
    }

    try {
      try {
        const api = String.fromEnvironment('ULTRATEL_API');
        final origin = Uri.parse(api);
        if (!stamp.valid ||
            origin.scheme != 'https' ||
            origin.host.isEmpty ||
            origin.port != 443 ||
            origin.authority.contains('@') ||
            origin.hasQuery ||
            origin.hasFragment ||
            (api != origin.origin && api != '${origin.origin}/')) {
          throw const FormatException();
        }
        final url = origin.replace(path: path);
        release = watchDevice(stamp, invalidate);
        if (!active) throw const FormatException();
        final method = reserve == null ? 'GET' : 'POST';
        final key = reserve?.call();
        if (!active) throw const FormatException();
        final body = key == null ? null : encode!(key);
        if (!active) throw const FormatException();
        final signed = signDevice(stamp, method, url, body, key);
        if (!active ||
            signed == null ||
            !identical(signed.stamp, stamp) ||
            signed.origin.toString() != origin.toString()) {
          throw const FormatException();
        }

        bool live() {
          if (!active) return false;
          try {
            if (signed.current() && active) return true;
          } catch (_) {}
          invalidate();
          return false;
        }

        if (!live()) throw const FormatException();
        final reply =
            await exchangeM2(
              url,
              method,
              body,
              key,
              signed.bearer,
              signed.proof,
              live,
              register,
            ).timeout(
              const Duration(seconds: 18),
              onTimeout: () {
                invalidate();
                throw const FormatException();
              },
            );
        if (!live() || reply.status != 200) throw const FormatException();
        final result = decode(reply.json);
        if (!live()) throw const FormatException();
        final unsubscribe = release;
        release = null;
        unsubscribe();
        if (!live()) throw const FormatException();
        return result;
      } finally {
        invalidate();
        release?.call();
      }
    } catch (_) {
      throw const FormatException();
    }
  }
}
