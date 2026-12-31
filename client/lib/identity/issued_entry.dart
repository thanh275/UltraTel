import 'dart:typed_data';

import 'entry_claims.dart';
import 'entry_operation.dart';
import 'entry_outcome.dart';
import 'entry_sign.dart';
import 'entry_strings.dart';
import 'live_entry.dart';
import 'live_device.dart' show DeviceCut;

final class _Hold {
  _Hold(this.handle, this.refresh);
  final bool refresh;
  final Object handle;
  JournalRow? row;
  DateTime? observed;
  InterruptedRefresh? interrupted;
  bool working = true, retiring = false, checking = false, reserved = false;
  bool watched = false, signing = false, committed = false, accepted = false;
  bool lost = false, readCut = false, dispatchStarted = false;
  bool Function()? proof;
  Object? signature;
  void Function()? stop, notify;
}

/// The journal independently verifies the issuer's pre-dispatch interruption.
final class InterruptedRefresh {
  InterruptedRefresh._(this._owner, this._hold, this.enrollment, this.renewal);
  final IssuedEntry _owner;
  final _Hold _hold;
  final PublishedEntry enrollment;
  final PublishedEntry? renewal;
  Object get handle => _hold.handle;
  EntryImage get image => renewal?.image ?? enrollment.image;

  bool remains(EntryKeyStore journal, Object ticket) =>
      identical(_owner.store, journal) &&
      identical(_owner.ticket, ticket) &&
      !_owner._closed &&
      _hold.refresh &&
      _hold.readCut &&
      !_hold.dispatchStarted &&
      !_hold.committed &&
      !_owner._cuts.contains(DeviceCut.input) &&
      !_owner._cuts.contains(DeviceCut.terminal) &&
      (identical(_owner._slot, _hold) ||
          _owner._slot == null &&
              _hold.retiring &&
              _owner._cuts.contains(DeviceCut.reads)) &&
      identical(enrollment, _owner._output[EntryOutput.enrollment]) &&
      identical(renewal, _owner._output[EntryOutput.renewal]) &&
      image.device.pinGrant.live;
}

/// Only interrupt runs inside the cut. It must make no external calls.
abstract interface class EntryReadBoundary implements EntryKeyStore {
  void interrupt(InterruptedRefresh? pause);

  bool delivered(Object handle, JournalRow committed);
}

/// One ticket journal. A signed dispatch can never return to prepared.
final class IssuedEntry {
  IssuedEntry({
    required this.ticket,
    required this.origin,
    required this.store,
    required this.vocabulary,
    required this.read,
    required this.now,
    required Set<DeviceCut> cuts,
  }) : _cuts = cuts;
  final Set<DeviceCut> _cuts;
  bool get admitting => !_closed && _cuts.isEmpty;
  int get turn => _turn;
  final Object ticket;
  final Uri origin;
  final EntryKeyStore store;
  final EntryVocabulary vocabulary;
  final EntryImage Function() read;
  final DateTime Function() now;
  static final _spent = Expando<bool>();
  // A cut may retire the handle after unsubscribe but before release.
  final _undelivered = Expando<bool>();
  _Hold? _slot;
  int _turn = 0;
  final _output = <EntryOutput, PublishedEntry>{};
  PublishedEntry? take(EntryOutput kind) =>
      !admitting || _slot != null || _retiring ? null : _output.remove(kind);

  bool _canPublish(EntryEvidence evidence, DateTime at) {
    if (evidence.output != EntryOutput.renewal) return true;
    final enrollment = _output[EntryOutput.enrollment];
    return enrollment != null && evidence.after.carries(enrollment.image, at);
  }

  void _publish(EntryEvidence evidence) {
    final kind = evidence.output;
    if (kind != EntryOutput.renewal) {
      // Only a renewal carries forward its enrollment.
      _output.clear();
    }
    if (kind != null) _output[kind] = PublishedEntry(evidence);
  }

  bool _closed = false, _retiring = false;
  Never _deny() => throw const FormatException();
  bool _held(_Hold h) =>
      admitting && !h.lost && !h.retiring && identical(_slot, h);
  void _take(Object value) {
    if (_spent[value] == true || identical(ticket, value)) _deny();
    _spent[value] = true;
  }

  DateTime _clock(_Hold h) {
    final previous = h.observed;
    final at = now();
    if (!at.isUtc || previous != null && at.isBefore(previous)) _deny();
    h.observed = at;
    return at;
  }

  bool _valid(
    _Hold h, {
    bool signed = false,
    bool minting = false,
    EntryEvidence? committing,
  }) {
    final row = h.row;
    if (h.checking) h.lost = true;
    if (!_held(h) || row == null) return false;
    h.checking = true;
    var current = false;
    try {
      final watch = h.notify;
      bool held() =>
          _held(h) &&
          identical(row, h.row) &&
          identical(watch, h.notify) &&
          row.image.device.pinGrant.live;
      bool timely() {
        final at = _clock(h);
        return (committing == null || committing.validAt(at)) &&
            (row.mark == EntryMark.committed
                ? row.evidence?.validAt(at) == true
                : entryRequestCurrent(row.image, row.request.command, at)) &&
            held();
      }

      // Only the exclusive signer can observe an unsigned dispatch.
      // Commit replaces the consumed proof with its journal witness.
      final dispatched = row.mark == EntryMark.dispatched;
      final pending =
          minting &&
          !signed &&
          h.working &&
          h.signing &&
          !h.committed &&
          h.signature == null &&
          h.proof == null &&
          h.notify != null;
      if (signed && !dispatched && row.mark != EntryMark.committed)
        return false;
      final check = h.proof, signature = h.signature;
      bool fresh() =>
          !dispatched ||
          pending ||
          signature != null &&
              watch != null &&
              check != null &&
              identical(h.signature, signature) &&
              identical(h.notify, watch) &&
              identical(h.proof, check) &&
              check() &&
              held() &&
              identical(h.signature, signature) &&
              identical(h.notify, watch) &&
              identical(h.proof, check);
      // Fence every external observation with the same live proof.
      bool fence() => held() && fresh() && held();
      if (!fence() ||
          !timely() ||
          !fence() ||
          !identical(read(), row.image) ||
          !fence() ||
          !identical(store.journal(h.handle), row) ||
          !fence() ||
          !identical(read(), row.image) ||
          !fence() ||
          !timely())
        return false;
      return current = fence();
    } catch (_) {
      return false;
    } finally {
      if (!current) h.lost = true;
      h.checking = false;
      _drain(h);
    }
  }

  _Hold _require(Object owner, Object handle) {
    final h = _slot;
    if (!identical(ticket, owner) ||
        h == null ||
        !identical(handle, h.handle) ||
        !_held(h) ||
        h.working ||
        h.checking)
      _deny();
    return h;
  }

  InterruptedRefresh? _interruption(_Hold h) {
    final enrollment = _output[EntryOutput.enrollment];
    if (enrollment == null) return null;
    final pause = h.interrupted ??= InterruptedRefresh._(
      this,
      h,
      enrollment,
      _output[EntryOutput.renewal],
    );
    return pause.remains(store, ticket) ? pause : null;
  }

  bool _keepEnrollment(_Hold h) {
    final pause = _interruption(h);
    if (pause == null) return false;
    final expected = pause.image, enrollment = pause.enrollment;
    // Repeated read cuts change turn. Destructive cuts clear the pair.
    bool held() => identical(_slot, h) && pause.remains(store, ticket);
    try {
      if (!identical(read(), expected) || !held()) return false;
      final at = _clock(h);
      if (!held() ||
          !expected.carries(enrollment.image, at) ||
          !expected.device.pinGrant.live ||
          !held() ||
          !identical(read(), expected) ||
          !held() ||
          !expected.device.pinGrant.live)
        return false;
      // Retirement of an unexposed refresh has no authority over
      // previously published enrollment. Only the original independently
      // read image, lineage, deadline and pin grant decide local retention.
      // firstSession separately consumes the matching durable receipt.
      final current = _clock(h);
      return expected.carries(enrollment.image, current) &&
          expected.device.pinGrant.live &&
          held();
    } catch (_) {
      return false;
    }
  }

  void _drain(_Hold h) {
    if (_retiring ||
        !h.retiring ||
        h.working ||
        h.checking ||
        !identical(_slot, h))
      return;
    // Keep the slot fenced through synchronous teardown.
    _retiring = true;
    final stop = h.stop;
    final committed = h.accepted && !h.lost ? h.row : null;
    final proof = committed?.evidence;
    final turn = _turn;
    bool active() =>
        admitting &&
        !h.lost &&
        h.accepted &&
        proof?.after.device.pinGrant.live == true &&
        turn == _turn &&
        identical(h, _slot);
    h.stop = h.notify = null;
    h.row = null;
    h.proof = null;
    h.signature = null;
    try {
      var accept = false;
      bool timely(EntryEvidence e) {
        if (!active()) return false;
        final at = _clock(h);
        return active() && e.validAt(at) && _canPublish(e, at) && active();
      }

      bool current(EntryEvidence e) =>
          active() && identical(read(), e.after) && timely(e);

      bool witnessed(JournalRow expected) {
        try {
          return active() &&
              identical(store.journal(h.handle), expected) &&
              active();
        } catch (_) {
          return false;
        }
      }

      var stopFailed = false;
      try {
        try {
          stop?.call();
        } catch (_) {
          // A detached listener can address only this retired, single-use
          // handle. Still close its durable reservation before deciding
          // whether the independent earlier enrollment remains usable.
          stopFailed = true;
        }
        // Unsubscribe may revoke the row without changing the image.
        accept =
            !stopFailed &&
            committed != null &&
            committed.mark == EntryMark.committed &&
            proof != null &&
            timely(proof) &&
            current(proof) &&
            witnessed(committed) &&
            current(proof);
      } finally {
        if (h.reserved) {
          store.retire(h.handle, accepted: accept && active());
        }
      }
      if (stopFailed) {
        // No proof, write or dispatch of the failed turn can escape.
        // A throwing journal retirement is always fatal in the outer catch.
        if (_keepEnrollment(h)) return;
        _deny();
      }
      // Retirement consumes the journal. Recheck the detached receipt.
      final journal = store;
      if (!accept ||
          journal is EntryReadBoundary &&
              !journal.delivered(h.handle, committed) ||
          !current(proof)) {
        if (!_keepEnrollment(h)) _output.clear();
        return;
      }
      _publish(proof);
      if (active()) {
        _undelivered[h.handle] = null;
      } else {
        _output.clear();
      }
    } catch (_) {
      _closed = true;
      _output.clear();
      _deny();
    } finally {
      if (identical(_slot, h)) _slot = null;
      _retiring = false;
    }
  }

  void _release(Object owner, Object handle) {
    if (!identical(owner, ticket)) return;
    final h = _slot;
    if (h != null && identical(h.handle, handle) && h.retiring) return;
    final bool owed;
    try {
      owed = _undelivered[handle] == true;
    } on ArgumentError {
      return;
    }
    try {
      if (h != null && identical(h.handle, handle)) _end(h, revoked: false);
      // Even a command with no output owes a final delivery decision.
      if (owed && _undelivered[handle] == true) _deny();
    } finally {
      if (owed) _undelivered[handle] = null;
    }
  }

  void _end(_Hold h, {required bool revoked}) {
    if (!identical(h, _slot)) return;
    if (revoked) {
      h.accepted = false;
      h.lost = true;
    }
    if (h.retiring) return;
    h.retiring = true;
    final notify = h.notify;
    h.notify = null;
    try {
      if (revoked) notify?.call();
    } finally {
      _drain(h);
    }
  }

  void invalidate({bool preserveOutput = false}) {
    ++_turn;
    if (!preserveOutput) _output.clear();
    final h = _slot;
    try {
      if (preserveOutput) {
        if (h != null) h.readCut = true;
        final journal = store;
        if (journal is EntryReadBoundary) {
          journal.interrupt(h == null ? null : _interruption(h));
        }
      }
    } finally {
      if (h != null) _end(h, revoked: true);
    }
  }

  void close() {
    _closed = true;
    invalidate();
  }

  EntryReservation _reserve(
    Object owner,
    Object handle,
    EntryCommand command,
    Uint8List? digits,
  ) {
    if (!identical(owner, ticket) || !admitting || _retiring || _slot != null)
      _deny();
    requireEntryVocabulary(vocabulary);
    _take(handle);
    if (command.op != 'refreshLocked') {
      _output.clear();
    } else {
      _output.removeWhere(
        (kind, _) =>
            kind != EntryOutput.enrollment && kind != EntryOutput.renewal,
      );
    }
    final h = _Hold(handle, command.op == 'refreshLocked');
    _slot = h;
    var accepted = false;
    try {
      final before = read();
      if (!_held(h)) _deny();
      final at = _clock(h);
      if (!_held(h)) _deny();
      authorizeEntry(before, command, digits, at);
      if (!_held(h) ||
          !identical(read(), before) ||
          !_held(h) ||
          !entryRequestCurrent(before, command, _clock(h)) ||
          !_held(h))
        _deny();
      h.reserved = true;
      final material = store.withdraw(handle, before, command, digits);
      _take(material.seal);
      if (!_held(h)) _deny();
      final request = bindEntryRequest(
        ticket,
        handle,
        origin,
        before,
        command,
        material,
        vocabulary,
      );
      final row = JournalRow(request, EntryMark.prepared);
      if (!_held(h) ||
          !identical(read(), before) ||
          !_held(h) ||
          !entryRequestCurrent(before, command, _clock(h)) ||
          !_held(h) ||
          !store.exchange(null, row) ||
          !_held(h))
        _deny();
      h.row = row;
      h.stop = store.onRevoked(handle, () => _end(h, revoked: true));
      if (!_valid(h)) _deny();
      accepted = true;
      return request.reservation;
    } catch (_) {
      _deny();
    } finally {
      h.working = false;
      if (!accepted) h.retiring = true;
      _drain(h);
    }
  }

  void Function() _watch(Object owner, Object handle, void Function() notify) {
    final h = _require(owner, handle);
    if (h.watched || h.row!.request.local || h.committed || h.signing) _deny();
    h.watched = true;
    h.notify = notify;
    if (!_valid(h)) {
      _end(h, revoked: true);
      _deny();
    }
    return () {
      if (identical(h.notify, notify)) h.notify = null;
    };
  }

  EntryProof _sign(
    Object owner,
    Object handle,
    String method,
    Uri uri,
    String body,
    String key,
  ) {
    final h = _require(owner, handle);
    if (h.signing || h.committed || h.notify == null) _deny();
    h.signing = h.working = true;
    final row = h.row!, request = row.request;
    bool authorized() =>
        h.notify != null && _valid(h, minting: true) && h.notify != null;
    try {
      if (row.mark != EntryMark.prepared ||
          method != request.method ||
          uri.toString() != request.url!.toString() ||
          key != request.reservation.key ||
          body != request.body ||
          !authorized())
        _deny();
      final sent = JournalRow(request, EntryMark.dispatched);
      // The first dispatched CAS may have an uncertain outcome.
      h.dispatchStarted = true;
      if (!store.exchange(row, sent)) _deny();
      h.row = sent;
      if (!authorized()) _deny();
      final signed = store.sign(sent);
      _take(signed.signature);
      // Pin the signature before the next external observation.
      if (!identical(signed.dispatched, sent)) _deny();
      h.signature = signed.signature;
      final raw = signed.headers;
      h.proof = raw.current;
      bool live() =>
          h.notify != null && _valid(h, signed: true) && h.notify != null;
      if (!live()) _deny();
      final proof = (
        device: raw.device,
        session: raw.session,
        flow: raw.flow,
        receipt: raw.receipt,
        current: live,
      );
      entryHeaders(
        request.command.op,
        key,
        request.reservation.fields.containsKey('flow_id'),
        proof,
      );
      if (!live()) _deny();
      return proof;
    } catch (_) {
      _end(h, revoked: true);
      _deny();
    } finally {
      h.working = false;
      _drain(h);
    }
  }

  bool _commit(Object owner, Object handle, Map<String, Object> payload) {
    final h = _require(owner, handle);
    if (h.committed) return false;
    h.working = h.committed = true;
    final prior = h.row!, local = prior.request.local;
    bool ready([EntryEvidence? committing]) =>
        (local || h.notify != null) &&
        _valid(h, signed: !local, committing: committing) &&
        (local || h.notify != null);
    var accepted = false;
    try {
      if (!ready()) return false;
      final wire = Map<String, Object>.unmodifiable(payload);
      if (!ready()) return false;
      final certificate = store.authenticated(prior);
      _take(certificate.token);
      if (!identical(certificate.signature, h.signature) ||
          local != (h.signature == null))
        return false;
      if (!ready()) return false;
      verifyEntryOutcome(prior, certificate, wire, vocabulary, _clock(h));
      final access =
          prior.request.command.op == 'unlock' ||
          prior.request.command.op == 'refreshLocked';
      final grant = prior.request.before.device.pinGrant;
      if (!grant.live ||
          !certificate.after.device.pinGrant.live ||
          access && !identical(grant, certificate.after.device.pinGrant)) {
        return false;
      }
      final committed = JournalRow(
        prior.request,
        EntryMark.committed,
        certificate,
      );
      if (!ready(certificate) || !store.exchange(prior, committed))
        return false;
      h.row = committed;
      h.proof = null;
      if (access &&
          !committed.image.device.pinGrant.follows(
            grant,
            prior.request.reservation.key,
          ))
        return false;
      h.accepted = accepted = ready();
      if (accepted) _undelivered[handle] = true;
      return accepted;
    } catch (_) {
      return false;
    } finally {
      h.working = false;
      try {
        if (!accepted) _end(h, revoked: true);
      } finally {
        _drain(h);
      }
    }
  }

  EntryPrimitives get primitives => (
    reserve: _reserve,
    sign: _sign,
    watch: _watch,
    decisionValue: (accept) => decisionWord(vocabulary, accept),
    commit: _commit,
    live: (owner, handle) {
      final h = _slot;
      return identical(owner, ticket) &&
          h != null &&
          identical(h.handle, handle) &&
          !h.working &&
          _valid(h, signed: h.row?.mark == EntryMark.dispatched);
    },
    release: _release,
  );
}
