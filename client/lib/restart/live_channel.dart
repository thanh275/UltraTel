import '../identity/entry_device.dart';
import '../identity/entry_encode.dart';
import '../identity/entry_sign.dart';
import '../restart_reconnect.dart';
import '../restart_store.dart';
import 'controller.dart';
import 'live_receipts.dart';

/// The atomic open rechecks pin, installation, scope, rights and lock order.
/// Null permit admits lookup only. A non-null permit is durably spent on
/// open, including on cancellation. sign only accepts the matching POST.
/// verify authenticates the exact signed result and records its proof
/// independently of the head revision. Release never undoes a spend.
typedef RestartSigning = ({
  bool Function(Object, R2VaultImage, Object?) open,
  bool Function(Object) live,
  void Function() Function(Object, void Function()) watch,
  EntryProof Function(Object, Uri, String, String) sign,
  RestartEvidence Function(Object, Map<String, Object>) verify,
  void Function(Object) release,
});

final class LiveRestartChannel {
  LiveRestartChannel(this.origin, this._native);
  final Uri origin;
  final RestartSigning _native;
  bool _closed = false, _opening = false;
  void Function()? _cancel;
  RestartEvidence? _verified;
  bool _dispatch = false;
  Never _deny() => throw const FormatException();

  EntryLease acquire(
    R2VaultImage expected,
    Pending pending,
    Object? permit,
    bool Function() owns,
  ) {
    if (_closed || _opening || _cancel != null || _verified != null) _deny();
    _opening = true;
    final dispatch = permit != null;
    final op = dispatch ? 'restartAccount' : 'restart';
    final handle = Object();
    final key = pending.operation;
    var attempted = false,
        released = false,
        watching = false,
        signing = false,
        committing = false,
        checking = false;
    void Function()? notify, detach;
    bool checkingProof = false, proofLost = false;
    bool Function()? proofLive;
    bool active() => !released && !_closed;
    bool current() {
      if (checking || !active()) return false;
      checking = true;
      try {
        return owns() && active() && _native.live(handle) && active();
      } catch (_) {
        return false;
      } finally {
        checking = false;
      }
    }

    void unwatch() {
      notify = null;
      final stop = detach;
      detach = null;
      stop?.call();
    }

    void release(bool revoked) {
      if (released) return;
      released = true;
      if (revoked) _verified = null;
      try {
        try {
          if (revoked) notify?.call();
        } finally {
          unwatch();
        }
      } finally {
        try {
          if (attempted) _native.release(handle);
        } finally {
          _cancel = null;
        }
      }
    }

    void cancel() => release(true);
    _cancel = cancel;
    try {
      if (origin.scheme != 'https' ||
          origin.host.isEmpty ||
          origin.port != 443 ||
          origin.authority.contains('@') ||
          origin.hasQuery ||
          origin.hasFragment ||
          origin.path.isNotEmpty && origin.path != '/' ||
          !sameRestart(expected.pin, pending) ||
          !sameRestart(expected.state.pending, pending) ||
          expected.locked ||
          !pending.matches(expected.state.installation) ||
          dispatch &&
              (expected.scope != R2VaultScope.binding ||
                  expected.state.fence != R2Fence.dispatched ||
                  !expected.state.attempted) ||
          !owns() ||
          !active())
        _deny();
      final fields = Map<String, Object>.unmodifiable({
        'operation_id': key,
        'generation': pending.generation,
        'protected_authorization': pending.origin,
      });
      final body = encodeEntry(op, key, fields);
      final url = origin.replace(path: entryPaths[op]!);
      if (!active() || !owns() || !active()) _deny();
      attempted = true;
      if (!_native.open(handle, expected, permit) || !current()) _deny();
      return (
        op: op,
        key: key,
        fields: fields,
        current: current,
        watch: (callback) {
          if (watching || signing || committing) _deny();
          watching = true;
          if (!current()) _deny();
          notify = callback;
          final remove = _native.watch(handle, cancel);
          if (!current()) {
            remove();
            _deny();
          }
          detach = remove;
          return unwatch;
        },
        sign: (name, uri, encoded, id) {
          if (signing || committing || detach == null) _deny();
          signing = true;
          if (name != op ||
              encoded != body ||
              id != key ||
              uri.toString() != url.toString() ||
              !current() ||
              committing ||
              detach == null)
            _deny();
          final proof = _native.sign(handle, url, body, key);
          final recheck = proof.current;
          bool valid(bool duringCommit) {
            bool eligible() =>
                active() &&
                signing &&
                watching &&
                detach != null &&
                committing == duringCommit &&
                !proofLost;
            if (checkingProof || checking) {
              proofLost = true;
              return false;
            }
            if (!eligible()) return false;
            checkingProof = true;
            try {
              final ok =
                  current() &&
                  eligible() &&
                  recheck() &&
                  eligible() &&
                  current() &&
                  eligible();
              if (!ok) proofLost = true;
              return ok;
            } catch (_) {
              proofLost = true;
              return false;
            } finally {
              checkingProof = false;
            }
          }

          final bound = (
            device: proof.device,
            session: proof.session,
            flow: proof.flow,
            receipt: proof.receipt,
            current: () => valid(false),
          );
          entryHeaders(op, key, false, bound);
          if (committing || !valid(false) || detach == null) _deny();
          proofLive = () => valid(true);
          return bound;
        },
        commit: (result) {
          if (committing) return false;
          committing = true;
          if (checking || checkingProof || proofLive == null || detach == null)
            return false;
          final copy = Map<String, Object>.unmodifiable(result);
          if (!proofLive!() || detach == null) return false;
          final signed = _native.verify(handle, copy);
          if (!matchesRestartReply(
                expected,
                signed,
                copy,
                dispatch: dispatch,
              ) ||
              !current() ||
              detach == null)
            return false;
          _verified = signed;
          _dispatch = dispatch;
          return true;
        },
        release: () => release(false),
      );
    } catch (_) {
      release(false);
      _deny();
    } finally {
      _opening = false;
    }
  }

  RestartEvidence take({required bool dispatch}) {
    final value = _verified;
    _verified = null;
    if (value == null || _closed || dispatch != _dispatch || _cancel != null)
      _deny();
    return value;
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _verified = null;
    _cancel?.call();
  }
}
