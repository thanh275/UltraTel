import 'dart:typed_data';

import '../access/controller.dart';
import '../runtime.dart' show ControlBlock, DeviceBinding;
import 'device_authority.dart' show PinGrant, PinState;
import 'entry_access.dart';
import 'entry_claims.dart' show EntryEvidence, entryId;
import 'entry_decode.dart';
import 'entry_device.dart';

/// A single submission, including receipt consumption after lease release.
final class _PinOwner {
  final bool offline, typing;
  late final EntryDevice device;
  late final PinState initial;
  PinState? committed;
  bool checking = false, attempted = false, lost = false;

  _PinOwner(this.offline, this.typing);

  bool deny() {
    lost = true;
    return false;
  }
}

/// Native owns the device, flow and monotonic control revision. It must
/// invalidate ownership synchronously on cancellation or replacement and
/// atomically reject stale revisions at protected commit, including refresh.
/// Proof acquisition consumes the borrowed digits synchronously, retaining
/// only a one-use sealed verifier reference. Neither native path may retain
/// or copy the input. A returned lease transfers release responsibility here
/// until EntryDevice acquires it.
mixin EntryPIN implements DeviceBinding {
  EntryDevice get entryDevice;
  bool entryCurrent();
  int get controlRevision;
  String? get currentFlow;
  EntryLease takeOnlineProof(Uint8List digits, int revision, String? flow);
  EntryLease takeRefresh();
  Stamp? issuedStamp();
  String? sealedReference();
  Duration remaining(int serverTime, int until);

  PinState pinState();

  /// Protected, synchronous classification under the current local lease.
  /// Only native may issue a sealed restart reference. Never open locally.
  Reply localCheck(Uint8List digits, PinGrant expected);

  _PinOwner? _pinOwner;

  void _begin(_PinOwner owner) {
    if (_pinOwner != null) throw const FormatException();
    _pinOwner = owner;
    owner.device = entryDevice;
    final s = pinState();
    owner.initial = s;
    if (s.revision < 0 ||
        (owner.typing && !owner.offline && s.revision == 0) ||
        s.revision > 9007199254740991 ||
        s.flow != null && !entryId(s.flow) ||
        s.pending ||
        s.online == owner.offline ||
        (owner.offline && !s.lease) ||
        (owner.typing &&
            (!s.typing || s.gate != Gate.pin || s.read || s.owner != null)) ||
        !_current(owner)) {
      throw const FormatException();
    }
  }

  // An ActiveDevice snapshot checks the binding on both sides of the native
  // read. Its grant retires even if the same visible state is later restored.
  // After the final immutable device field, consult only private latches.
  bool _held(_PinOwner owner, PinState sample) =>
      identical(entryDevice, owner.device) &&
      identical(_pinOwner, owner) &&
      sample.grant.live &&
      !owner.lost;

  bool _current(_PinOwner owner, [bool Function()? leaseLive]) {
    if (owner.lost || owner.checking || !identical(_pinOwner, owner)) {
      return owner.deny();
    }
    owner.checking = true;
    var valid = false;
    try {
      final expected = owner.committed ?? owner.initial;
      valid =
          expected.grant.live &&
          (leaseLive == null || leaseLive()) &&
          !owner.lost &&
          entryCurrent() &&
          pinState() == expected &&
          _held(owner, expected);
      return valid;
    } finally {
      if (!valid) owner.deny();
      owner.checking = false;
    }
  }

  bool _commit(_PinOwner owner, EntryLease lease, Map<String, Object> result) {
    if (owner.attempted || owner.checking || owner.offline) return owner.deny();
    owner.attempted = true;
    var accepted = false;
    try {
      final op = owner.typing ? 'unlock' : 'refreshLocked';
      if (lease.op != op || !_current(owner, lease.current)) return false;
      // Validate an immutable image for this operation before asking native
      // to authenticate it. Reading a caller-provided map may itself reenter.
      final image = decodeEntry(op, result);
      final before = owner.initial;
      if (before.revision >= 9007199254740991 ||
          image['control_revision'] != before.revision + 1 ||
          (before.gate == Gate.revoked && image['state'] != 'revoked') ||
          !_current(owner, lease.current))
        return false;
      owner.checking = true;
      if (!lease.commit(image) ||
          owner.lost ||
          !lease.current() ||
          owner.lost) {
        return false;
      }
      final after = pinState();
      if (!after.grant.follows(before.grant, lease.key) ||
          !EntryEvidence.matchesPinResult(op, before, after, image) ||
          !_held(owner, after))
        return false;
      owner.committed = after;
      accepted = true;
      return true;
    } finally {
      if (!accepted) owner.deny();
      owner.checking = false;
    }
  }

  EntryLease _bound(EntryLease lease, _PinOwner owner) => (
    op: lease.op,
    key: lease.key,
    fields: lease.fields,
    sign: lease.sign,
    current: () => _current(owner) && _current(owner, lease.current),
    watch: lease.watch,
    commit: (result) => _commit(owner, lease, result),
    release: lease.release,
  );

  static Reply _localReply(Reply reply) {
    if (reply.stamp != null) throw const FormatException();
    final ref = reply.restartRef;
    final delay = reply.remaining;
    switch (reply.answer) {
      case Answer.open:
        throw const FormatException();
      case Answer.startOver:
        if (ref == null || ref.trim().isEmpty || delay != null) {
          throw const FormatException();
        }
      case Answer.timed:
        if (ref != null || delay == null || delay <= Duration.zero) {
          throw const FormatException();
        }
      case Answer.wrong:
      case Answer.locked:
      case Answer.revoked:
      case Answer.unavailable:
        if (ref != null || delay != null) throw const FormatException();
    }
    return reply;
  }

  @override
  Future<Reply> verify(Uint8List digits, {required bool offline}) {
    final owner = _PinOwner(offline, true);
    EntryLease? proof;
    late final Reply local;
    try {
      try {
        if (digits.length != 6 || digits.any((value) => value > 9)) {
          throw const FormatException();
        }
        _begin(owner);
        final s = owner.initial;
        if (offline) {
          local = localCheck(digits, s.grant);
        } else {
          proof = takeOnlineProof(digits, s.revision, s.flow);
        }
      } finally {
        digits.fillRange(0, digits.length, 0);
      }
      if (!_current(owner)) throw const FormatException();
      if (offline) {
        final reply = _localReply(local);
        if (!_current(owner)) throw const FormatException();
        _pinOwner = null;
        return Future<Reply>.value(reply);
      }
      return _unlock(owner, proof!);
    } catch (_) {
      try {
        proof?.release();
      } catch (_) {
        // Never expose native errors.
      } finally {
        if (identical(_pinOwner, owner)) _pinOwner = null;
      }
      return Future<Reply>.error(const FormatException());
    }
  }

  Future<Reply> _unlock(_PinOwner owner, EntryLease proof) async {
    var acquired = false;
    bool current() => _current(owner);
    try {
      try {
        final reply = await EntryAccess(owner.device).unlock(
          () {
            if (acquired || !current()) throw const FormatException();
            final lease = _bound(proof, owner);
            acquired = true;
            return lease;
          },
          owner.initial.revision,
          owner.initial.flow,
          issuedStamp,
          sealedReference,
          current,
          remaining: remaining,
        );
        final state = owner.committed;
        if (state == null ||
            (reply.answer == Answer.open &&
                !identical(reply.stamp, state.owner)) ||
            !current())
          throw const FormatException();
        return reply;
      } finally {
        if (!acquired) proof.release();
      }
    } catch (_) {
      throw const FormatException();
    } finally {
      if (identical(_pinOwner, owner)) _pinOwner = null;
    }
  }

  @override
  Future<ControlBlock?> renew() async {
    final owner = _PinOwner(false, false);
    bool current() => _current(owner);
    try {
      _begin(owner);
      final block = await EntryAccess(owner.device).refresh(
        () {
          if (!current()) throw const FormatException();
          return _bound(takeRefresh(), owner);
        },
        current,
        remaining,
      );
      final state = owner.committed;
      if (state == null ||
          block.revision != state.revision ||
          block.next != state.gate ||
          !current())
        throw const FormatException();
      return block;
    } catch (_) {
      throw const FormatException();
    } finally {
      if (identical(_pinOwner, owner)) _pinOwner = null;
    }
  }
}
