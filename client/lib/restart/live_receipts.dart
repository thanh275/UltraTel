import '../restart_host.dart' show RestartSnapshot;
import '../restart_reconnect.dart';
import '../restart_store.dart';
import 'controller.dart';

bool sameRestart(Pending? a, Pending? b) {
  if (a == null || b == null) return a == null && b == null;
  return a.install == b.install &&
      a.operation == b.operation &&
      a.origin == b.origin &&
      a.oldAccount == b.oldAccount &&
      a.device == b.device &&
      a.generation == b.generation &&
      a.pinEpoch == b.pinEpoch;
}

bool sameRestartState(RestartSnapshot a, RestartSnapshot b) =>
    identical(a.session, b.session) &&
    identical(a.revision, b.revision) &&
    a.installation == b.installation &&
    a.attempted == b.attempted &&
    a.fence == b.fence &&
    sameRestart(a.pending, b.pending);

bool sameRestartImage(R2VaultImage a, R2VaultImage b) =>
    identical(a.ticket, b.ticket) &&
    identical(a.vault, b.vault) &&
    a.scope == b.scope &&
    a.locked == b.locked &&
    sameRestart(a.pin, b.pin) &&
    sameRestartState(a.state, b.state);

enum RestartFinding { absent, eligible, stopped, lockUnknown, committed }

/// This is the result of the paired verifier's durable readback, never
/// generated from HTTP fields. A lookup omits the account on the wire.
typedef RestartEvidence = ({
  Object proof,
  Pending pending,
  RestartFinding finding,
  Receipt? receipt,
});

bool sameReceipt(Receipt a, Receipt b) =>
    a.operation == b.operation &&
    a.device == b.device &&
    a.generation == b.generation &&
    a.account == b.account &&
    a.receipt == b.receipt &&
    a.cutoverSeq == b.cutoverSeq;

bool matchesRestartReply(
  R2VaultImage image,
  RestartEvidence evidence,
  Map<String, Object> reply, {
  required bool dispatch,
}) {
  // Numeric equality is not wire type equality (1 == 1.0 in Dart).
  // Freeze once, then require the precise scalar type of every field.
  final checked = <String, Object>{};
  for (final e in reply.entries) {
    final name = e.key;
    final v = e.value;
    if (checked.length >= 6 || checked.containsKey(name)) return false;
    if (const {'generation', 'cutoverSeq', 'cutover_seq'}.contains(name)) {
      if (v is! int || v < 1 || v > 9007199254740991) return false;
    } else if (v is! String || v.trim().isEmpty || v.trim() != v) {
      return false;
    }
    checked[name] = v;
  }
  reply = Map<String, Object>.unmodifiable(checked);
  final p = evidence.pending;
  if (!sameRestart(image.pin, p) ||
      !sameRestart(image.state.pending, p) ||
      image.locked ||
      !p.matches(image.state.installation))
    return false;
  final receipt = evidence.receipt;
  if (evidence.finding != RestartFinding.committed) {
    if (dispatch || receipt != null || reply.length != 1) return false;
    return switch (evidence.finding) {
      RestartFinding.eligible =>
        reply['state'] == 'eligible' &&
            image.scope == R2VaultScope.binding &&
            image.state.fence == R2Fence.fresh &&
            !image.state.attempted,
      RestartFinding.absent => reply['state'] == 'absent',
      RestartFinding.stopped => reply['state'] == 'stopped',
      RestartFinding.lockUnknown => reply['state'] == 'lock_unknown',
      RestartFinding.committed => false,
    };
  }
  if (receipt == null ||
      receipt.device != p.device ||
      receipt.operation != p.operation ||
      receipt.account.isEmpty ||
      receipt.account == p.oldAccount ||
      receipt.receipt.isEmpty ||
      receipt.cutoverSeq < 1 ||
      receipt.cutoverSeq > 9007199254740991 ||
      receipt.generation != p.generation + 1 ||
      reply['generation'] != receipt.generation)
    return false;
  if (dispatch) {
    return reply.length == 6 &&
        image.scope == R2VaultScope.binding &&
        image.state.fence == R2Fence.dispatched &&
        image.state.attempted &&
        reply['operation'] == receipt.operation &&
        reply['device'] == receipt.device &&
        reply['account'] == receipt.account &&
        reply['receipt'] == receipt.receipt &&
        reply['cutoverSeq'] == receipt.cutoverSeq;
  }
  return reply.length == 4 &&
      reply['state'] == 'committed' &&
      reply['receipt_id'] == receipt.receipt &&
      reply['cutover_seq'] == receipt.cutoverSeq;
}
