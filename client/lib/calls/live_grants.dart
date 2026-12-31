import 'dart:async';
import 'dart:convert';

import 'call_request.dart';
import 'device_signaling.dart';
import 'live_link.dart';
import 'verified_events.dart';

typedef CallClaim = ({
  String mode,
  Uri uri,
  String body,
  String operation,
  String call,
  int? seat,
  int? revision,
  int? epoch,
});
typedef NativeOffer = ({
  Object proof,
  int sequence,
  String kind,
  String call,
  int revision,
  int seat,
  int revokedThrough,
  String caller,
  String mode,
  bool group,
});

/// A ring proof authorizes this decline independently of local silence.
/// claim authenticates the exact POST, consumes the operation and verifies
/// the leg's backend grant (including epoch) or the current ring grant.
/// next offers a single independently verified, device-only event. consume
/// persists the exact sequence under lock. finish never replays an offer.
typedef CallGrants = ({
  String Function(Object) operation,
  bool Function(Object, String, int) ringing,
  void Function(Object, String) silence,
  ({String credential, String device}) Function(Object, Object, CallClaim)
  claim,
  bool Function(Object, Object) current,
  void Function() Function(Object, Object, void Function()) watch,
  void Function(Object, Object) release,
  void Function() Function(Object, void Function()) listen,
  NativeOffer? Function(Object) next,
  bool Function(Object, NativeOffer) authentic,
  bool Function(Object, NativeOffer) consume,
  void Function(Object, Object, bool) finish,
});

mixin LiveGrants on LiveLink implements CallEventSource {
  CallGrants get grants;
  final _claims = <String, ({bool leg, void Function() revoke})>{};
  bool _issuing = false, _listened = false;
  void Function()? _disposeEvents;
  static const _requests = {
    '/v1/calls/grant': 'issueCallGrant',
    '/v1/calls/grant/release': 'revokeCallGrant',
    '/v1/calls/quality': 'reportMedia',
    '/v1/calls/end': 'endCall',
    '/v1/rooms/leave': 'leaveCallRoom',
    '/v1/calls/link': 'signalCall',
    '/v1/calls/decline': 'declineCall',
  };
  static bool _header(String value, int max) =>
      value.isNotEmpty &&
      value.length <= max &&
      value.codeUnits.every((u) => u >= 33 && u <= 126 && u != 44);

  String nextOperation() {
    if (!live) denyCall();
    final op = grants.operation(ticket);
    if (!_header(op, 192) || _claims.containsKey(op) || !live) denyCall();
    return op;
  }

  bool validRing(String id, int revision) =>
      id.trim().isNotEmpty &&
      revision > 0 &&
      revision <= 9007199254740991 &&
      live &&
      grants.ringing(ticket, id, revision) &&
      live;
  void silence(String id) {
    if (id.trim().isNotEmpty) grants.silence(ticket, id);
  }

  DeviceCallGrant? claim(String mode, Uri uri, String body, String operation) {
    if (_issuing || _claims.containsKey(operation)) return null;
    _issuing = true;
    final turn = legTurn;
    final handle = Object();
    var attempted = false, released = false, watching = false, checking = false;
    void Function()? detach, changed;
    void unwatch() {
      changed = null;
      final remove = detach;
      detach = null;
      remove?.call();
    }

    void end(bool revoked) {
      if (released) return;
      released = true;
      try {
        try {
          if (revoked) changed?.call();
        } finally {
          unwatch();
        }
      } finally {
        try {
          if (attempted) grants.release(ticket, handle);
        } finally {
          if (attempted) _claims.remove(operation);
        }
      }
    }

    void revoke() => end(true);
    var handedOff = false;
    try {
      final op = _requests[uri.path];
      if (op == null ||
          origin.scheme != 'https' ||
          origin.port != 443 ||
          origin.host.isEmpty ||
          origin.authority.contains('@') ||
          origin.hasQuery ||
          origin.hasFragment ||
          origin.path.isNotEmpty && origin.path != '/' ||
          !_header(operation, 192) ||
          body.isEmpty ||
          body.length > 1048576)
        return null;
      final obj = jsonDecode(body);
      if (obj is! Map<String, dynamic>) return null;
      final fields = Map<String, Object>.from(obj);
      final packet = encodeCallRequest(op, fields, operation);
      if (packet.proof != mode ||
          packet.body != body ||
          uri.toString() != origin.replace(path: packet.path).toString())
        return null;
      final command = (
        mode: mode,
        uri: uri,
        body: body,
        operation: operation,
        call: fields['call'] as String,
        seat: fields['seat'] as int?,
        revision: fields['revision'] as int?,
        epoch: fields['epoch'] as int?,
      );
      bool owner() =>
          !released &&
          (mode == 'leg' ? sameLeg(command.call, command.seat!, turn) : live) &&
          !released;
      bool current() {
        if (checking || released) return false;
        checking = true;
        try {
          return owner() && grants.current(ticket, handle) && owner();
        } catch (_) {
          return false;
        } finally {
          checking = false;
        }
      }

      if (!owner()) return null;
      _claims[operation] = (leg: mode == 'leg', revoke: revoke);
      attempted = true;
      final proof = grants.claim(ticket, handle, command);
      if (!_header(proof.credential, 8192) ||
          !_header(proof.device, 8192) ||
          !current())
        return null;
      handedOff = true;
      return (
        evidence: (
          credential: proof.credential,
          device: proof.device,
          current: current,
        ),
        watch: (callback) {
          if (watching || released) denyCall();
          watching = true;
          changed = callback;
          if (!current()) {
            revoke();
            denyCall();
          }
          final remove = grants.watch(ticket, handle, revoke);
          if (released) {
            remove();
            denyCall();
          }
          detach = remove;
          if (!current()) {
            revoke();
            denyCall();
          }
          return unwatch;
        },
        release: () => end(false),
      );
    } catch (_) {
      return null;
    } finally {
      try {
        if (!handedOff) end(false);
      } finally {
        _issuing = false;
      }
    }
  }

  @override
  void Function() watchCallEvents(Future<bool> Function(CallEvent) accept) {
    if (_listened) denyCall();
    _listened = true;
    var closed = false, running = false, again = false;
    var last = 0;
    void Function()? detach;
    void Function()? finishPending;
    bool active() => !closed && live && !closed;
    void stop() {
      if (closed) return;
      closed = true;
      _disposeEvents = null;
      try {
        finishPending?.call();
      } finally {
        detach?.call();
      }
    }

    Future<bool> offer(NativeOffer row) async {
      var consumed = false,
          attempted = false,
          accepted = false,
          finished = false;
      void finish() {
        if (finished) return;
        finished = true;
        finishPending = null;
        grants.finish(ticket, row.proof, accepted);
      }

      finishPending = finish;
      bool current() =>
          !finished &&
          active() &&
          grants.authentic(ticket, row) &&
          active() &&
          !finished;
      try {
        final ring = row.kind == 'call.ringing';
        if (row.sequence <= last ||
            row.sequence > 9007199254740991 ||
            row.revision < 1 ||
            row.revision > 9007199254740991 ||
            row.call.trim().isEmpty ||
            row.call.length > 384 ||
            !ring &&
                (row.caller.isNotEmpty || row.group || row.mode.isNotEmpty) ||
            ring &&
                (!validRing(row.call, row.revision) ||
                    row.caller.isEmpty ||
                    !const {'audio', 'video'}.contains(row.mode)) ||
            !current())
          return false;
        last = row.sequence;
        final ok = await accept((
          sequence: row.sequence,
          kind: row.kind,
          call: row.call,
          revision: row.revision,
          seat: row.seat,
          revokedThrough: row.revokedThrough,
          caller: row.caller,
          mode: row.mode,
          group: row.group,
          current: current,
          consume: () {
            if (attempted) return false;
            attempted = true;
            return consumed =
                current() && grants.consume(ticket, row) && current();
          },
        ));
        accepted = ok && consumed && current();
        return accepted;
      } finally {
        finish();
      }
    }

    Future<void> drain() async {
      try {
        while (active()) {
          again = false;
          final row = grants.next(ticket);
          if (row == null) return;
          if (!await offer(row) && !active()) return;
        }
      } catch (_) {
        stop();
      } finally {
        running = false;
      }
    }

    void schedule() {
      if (closed) return;
      if (running) {
        again = true;
        return;
      }
      running = true;
      // Registration may notify inline. Delivery must start after return.
      Future<void>.microtask(drain).whenComplete(() {
        if (again && !closed) schedule();
      }).ignore();
    }

    _disposeEvents = stop;
    try {
      if (!active()) denyCall();
      final off = grants.listen(ticket, schedule);
      if (closed) {
        off();
        denyCall();
      }
      detach = off;
      if (!active()) denyCall();
      schedule();
      return stop;
    } catch (_) {
      stop();
      denyCall();
    }
  }

  void retireGrants({required bool all}) {
    var failed = false;
    try {
      if (all) _disposeEvents?.call();
    } catch (_) {
      failed = true;
    }
    for (final claim in _claims.values.toList(growable: false)) {
      if (!all && !claim.leg) continue;
      try {
        claim.revoke();
      } catch (_) {
        failed = true;
      }
    }
    if (failed) denyCall();
  }
}
