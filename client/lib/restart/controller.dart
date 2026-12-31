import 'dart:typed_data';

import '../access/controller.dart';

// @A4a A4b
// Local queue belongs to one installation. No PIN, unlock grant or plaintext message is part of a request.
final class Pending {
  final String install, operation, origin, oldAccount, device;
  final int generation, pinEpoch;
  const Pending(
    this.install,
    this.operation,
    this.origin,
    this.oldAccount,
    this.device,
    this.generation,
    this.pinEpoch,
  );
  bool matches(String current) =>
      install.isNotEmpty &&
      install == current &&
      operation.isNotEmpty &&
      origin.isNotEmpty &&
      oldAccount.isNotEmpty &&
      device.isNotEmpty &&
      generation > 0 &&
      pinEpoch > 0;
}

final class Receipt {
  final String operation, device, account, receipt;
  final int generation, cutoverSeq;
  const Receipt(
    this.operation,
    this.device,
    this.account,
    this.receipt,
    this.generation,
    this.cutoverSeq,
  );
}

abstract interface class RestartVault {
  String get installation;
  // True while the queue is unreadable or an operation needs reconciliation.
  bool get blocked;
  // Consume a one-use verifier handle. Persist encrypted command and change local roles indivisibly.
  Future<void> sealAndPromote(
    String reference, {
    required bool contacts,
    required bool eraseConfigured,
  });
  Future<Pending?> head();
  // Must verify binding and current lock, install ONLY new keys + empty state and a durable receipt.
  Future<Stamp?> installFresh(Pending pending, Receipt receipt);
  // Clear only this pending command, never a replacement. Requires installation-bound validation.
  Future<bool> acknowledge(Pending pending, Stamp accepted);
}

abstract interface class RestartTransport {
  // Authenticated origin, distinct from an ordinary chat bearer. Same id after loss of response.
  Future<Receipt?> commit(
    String operation,
    Map<String, Object> body,
    String id,
  );
}

final class RestartController implements GuardPort {
  final GuardPort base;
  final RestartVault vault;
  final RestartTransport transport;
  bool _staging = false, _sending = false, _blocked = false;
  int _turn = 0;
  RestartController(this.base, this.vault, this.transport);
  @override
  bool get restartPending => _staging || _sending || _blocked || vault.blocked;
  @override
  Future<void> preserveRestart(String ref) async {
    _turn++;
    if (_staging || ref.isEmpty) {
      _blocked = true;
      return;
    }
    _staging = true;
    _blocked = true;
    try {
      await vault.sealAndPromote(ref, contacts: false, eraseConfigured: false);
      _blocked = !vault.blocked;
    } finally {
      _staging = false;
    }
  }

  @override
  Future<Stamp?> reconcileRestart() async {
    if (_staging || _sending || _blocked || !vault.blocked) return null;
    _sending = true;
    try {
      final installation = vault.installation;
      final turn = _turn;
      bool current() =>
          !_staging &&
          !_blocked &&
          _turn == turn &&
          vault.installation == installation;
      if (installation.isEmpty) return null;
      final x = await vault.head();
      if (!current() || !vault.blocked || x == null || !x.matches(installation))
        return null;
      bool samePending(Pending? pending) =>
          current() &&
          vault.blocked &&
          pending != null &&
          pending.install == x.install &&
          pending.operation == x.operation &&
          pending.origin == x.origin &&
          pending.oldAccount == x.oldAccount &&
          pending.device == x.device &&
          pending.generation == x.generation &&
          pending.pinEpoch == x.pinEpoch;
      if (!samePending(await vault.head())) return null;
      final result = await transport.commit('restartAccount', Map<String, Object>.unmodifiable({
        'operation_id': x.operation,
        'generation': x.generation,
        'protected_authorization': x.origin,
      }), x.operation);
      if (result == null ||
          result.operation != x.operation ||
          result.device != x.device ||
          result.generation != x.generation + 1 ||
          result.account.isEmpty ||
          result.account == x.oldAccount ||
          result.cutoverSeq < 1 ||
          result.receipt.isEmpty ||
          !current() ||
          !vault.blocked ||
          !samePending(await vault.head()))
        return null;
      final stamp = await vault.installFresh(x, result);
      if (stamp == null ||
          !stamp.valid ||
          stamp.account != result.account ||
          stamp.device != x.device ||
          stamp.pinEpoch != x.pinEpoch + 1 ||
          stamp.generation != result.generation ||
          !current() ||
          !vault.blocked ||
          !base.mayRead(stamp) ||
          !samePending(await vault.head()) ||
          !base.mayRead(stamp))
        return null;
      if (!await vault.acknowledge(x, stamp) ||
          !current() ||
          vault.blocked ||
          !base.mayRead(stamp))
        return null;
      return stamp;
    } finally {
      _sending = false;
    }
  }

  @override
  Future<Reply> verify(Uint8List digits, {required bool offline}) async {
    if (restartPending || !base.mayType(offline: offline))
      return const Reply(Answer.unavailable);
    final reply = await base.verify(digits, offline: offline);
    if (reply.answer == Answer.startOver) {
      _blocked = true;
      base.cover();
      base.invalidateReads();
      base.discardContent();
      base.stopCall();
    }
    return reply;
  }

  @override
  bool mayType({required bool offline}) =>
      !restartPending && base.mayType(offline: offline);
  @override
  bool mayRead(Stamp stamp) => !restartPending && base.mayRead(stamp);
  @override
  bool mayRing() => !restartPending && base.mayRing();
  @override
  bool currentControl(int revision, Gate next) =>
      base.currentControl(revision, next);
  @override
  Future<Stamp?> takeRegistration(String flow) async {
    if (restartPending) return null;
    return base.takeRegistration(flow);
  }

  @override
  void cover() => base.cover();
  @override
  void invalidateReads() => base.invalidateReads();
  @override
  void discardContent() => base.discardContent();
  @override
  void stopCall() => base.stopCall();
  @override
  void reconnectCallFor(Duration limit) {
    if (restartPending) {
      base.stopCall();
    } else {
      base.reconnectCallFor(limit);
    }
  }
}

// @A4c
final class PeerNotice {
  static const text = 'Người dùng này đã xóa tài khoản và bắt đầu lại.';
  final Map<String, int> _shown = {};
  String? accept(String room, int cutover, {required bool allowedPeer}) {
    if (!allowedPeer || room.isEmpty || cutover <= (_shown[room] ?? 0))
      return null;
    _shown[room] = cutover;
    return text;
  }

  void clear() => _shown.clear();
}
