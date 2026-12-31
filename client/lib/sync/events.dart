import 'dart:async';

import 'event_admission.dart';
import 'events_native.dart' if (dart.library.js_interop) 'events_web.dart' as wire;

/// The protected source verifies the signed origin, lifetime, consent, sync
/// unlock and trusted reference. It issues single-use proofs and coalesces
/// authenticated pulls through separate native callbacks for each subscription.
/// Changes to session rights invalidate outstanding reservations synchronously.
abstract interface class EventAuthority {
  bool allowed(String subscription);
  EventTicket reserve(Uri url, String subscription);
  void requestPull(String subscription);
  void Function() watch(void Function() changed);
}

final class EventClient {
  EventClient(EventAuthority authority, Uri origin, String environment)
      : _authority = authority,
        _url = _endpoint(origin),
        _environment = environment;

  final EventAuthority _authority;
  final Uri _url;
  final String _environment;
  bool _started = false;
  bool _closed = false;
  void Function()? _detach;
  var _epoch = <void Function()>{};

  static Uri _endpoint(Uri origin) {
    final host = origin.host;
    final labels = host.split('.');
    final label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
    if (origin.scheme != 'https' ||
        origin.port != 443 ||
        origin.authority.contains('@') ||
        origin.hasQuery ||
        origin.hasFragment ||
        (origin.path.isNotEmpty && origin.path != '/') ||
        host.length > 253 ||
        !labels.every(label.hasMatch) ||
        RegExp(r'^(?:[0-9]+|0x[0-9a-f]*)$').hasMatch(labels.last)) {
      throw const FormatException();
    }
    return Uri.parse('wss://$host/v1/events');
  }

  static void _safe(void Function() action) {
    try {
      action();
    } catch (_) {}
  }

  bool _active(Set<void Function()> epoch) =>
      !_closed && identical(epoch, _epoch);

  void start() {
    if (_started || _closed) return;
    _started = true;
    try {
      final detach = _authority.watch(_changed);
      if (_closed) {
        _safe(detach);
        return;
      }
      _detach = detach;
      _changed();
    } catch (_) {
      close();
    }
  }

  void _changed() {
    if (_closed) return;
    final previous = _epoch;
    final epoch = _epoch = <void Function()>{};
    for (final cancel in previous.toList()) {
      _safe(cancel);
    }
    previous.clear();
    if (!_active(epoch) || _detach == null) return;
    scheduleMicrotask(() {
      for (final subscription in const ['control', 'sync']) {
        if (!_active(epoch)) return;
        _serve(epoch, subscription).ignore();
      }
    });
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final detach = _detach;
    _detach = null;
    final previous = _epoch;
    _epoch = <void Function()>{};
    for (final cancel in previous.toList()) {
      _safe(cancel);
    }
    previous.clear();
    if (detach != null) _safe(detach);
  }

  Future<void> _serve(Set<void Function()> epoch, String subscription) async {
    var failures = 0;

    bool permitted() {
      if (!_active(epoch)) return false;
      try {
        return _authority.allowed(subscription) && _active(epoch);
      } catch (_) {
        return false;
      }
    }

    while (permitted()) {
      EventAdmission? owned;
      void Function()? stop;
      var ended = false;
      final stable = Stopwatch();

      void cancel() {
        if (ended) return;
        ended = true;
        final transport = stop;
        stop = null;
        if (transport != null) _safe(transport);
        owned?.close();
      }

      epoch.add(cancel);
      try {
        final ticket = _authority.reserve(_url, subscription);
        if (ended || !permitted()) {
          _safe(ticket.release);
          return;
        }
        final admission = EventAdmission(ticket, _environment, subscription);
        if (ended || !_active(epoch)) {
          admission.close();
          return;
        }
        owned = admission;

        bool current() =>
            !ended && permitted() && !ended && admission.current() &&
            !ended && _active(epoch);

        void onCancel(void Function() action) {
          if (!current()) {
            _safe(action);
            return;
          }
          stop = action;
        }

        void receive(String message) {
          if (!current()) return;
          if (message != 'heartbeat' && message != 'control' &&
              message != 'refresh') return;
          if (!stable.isRunning) stable.start();
          final wake = admission.wake(message);
          if (!current()) return;
          if ((wake || message == 'heartbeat') &&
              stable.elapsed >= const Duration(seconds: 30)) {
            failures = 0;
          }
          if (wake && current()) {
            try {
              _authority.requestPull(subscription);
            } catch (_) {}
            if (!current()) cancel();
          }
        }

        if (current()) {
          await wire.runEventSocket(
            _url, admission.openFrame, current, onCancel, receive,
          );
        }
      } catch (_) {
        // Failed reservations and lost sockets share the same retry budget.
      } finally {
        epoch.remove(cancel);
        cancel();
      }
      if (!_active(epoch) || failures >= 6 || !permitted()) return;
      final delay = Duration(seconds: 1 << failures);
      failures++;
      final ready = Completer<void>();
      final timer = Timer(delay, () {
        if (!ready.isCompleted) ready.complete();
      });
      void cancelDelay() {
        timer.cancel();
        if (!ready.isCompleted) ready.complete();
      }

      epoch.add(cancelDelay);
      try {
        await ready.future;
      } finally {
        epoch.remove(cancelDelay);
        timer.cancel();
      }
      if (!_active(epoch)) return;
    }
  }
}
