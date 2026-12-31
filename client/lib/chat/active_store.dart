import '../access/controller.dart' show Stamp;
import '../alerts/mobile_wake.dart' show MobileWake, WakeChoice;
import '../chat_installation.dart' show EntryBinding, EntryStore;
import '../identity/controller.dart' show Purpose;
import '../identity/entry_auth.dart' show EntryAuth;
import '../identity/entry_edit.dart' show EntryEditLease;
import '../identity/entry_logout.dart' show EntryLogoutLease;
import '../runtime.dart' show ProtectedSend, SessionProof;
import 'session.dart' show TargetChange, PendingReceipt;
import 'store_actions.dart' show StoreActions, StoreActionsSource;
import 'store_views.dart' show StoreViews, StoreViewsSource;

/// Native authority independently verifies immutable requests and atomically
/// reserves their rights. Recheck ownership at every callback and commit,
/// consume rights once and retain ambiguous operations across release.
/// Never reuse retired grants. Only fresh credentials restore authorization.
abstract interface class StoreTransactions {
  /// Bind the exact stamp or current read owner and epoch. Return null when
  /// unauthorized. A retired capture must remain invalid permanently.
  bool Function()? capture(Stamp? stamp);
  int get generation;
  DateTime? trustedNow();
  TargetChange? pendingTarget(Stamp stamp);
  PendingReceipt? pendingReceipt(Stamp stamp);
  Future<List<({String key, String body})>> pendingSends(Stamp stamp);
  bool storeReceipt(Stamp stamp, String key, String originalBody,
      Map<String, Object> receipt);
  ProtectedSend? bindSend(
      Stamp stamp, String method, Uri uri, String body, String key);
  SessionProof? proofFor(
      Stamp stamp, String method, Uri uri, String? body, String? key);
  EntryEditLease reserveEdit(
      Stamp stamp, Purpose purpose, String op, EntryAuth device);
  EntryLogoutLease reserveLogout(Stamp stamp, String op, EntryAuth device);
  void cancelAll();

  /// Confirm actual reference invalidation and cache cleanup for this exact
  /// challenge, generation and turn only.
  ({
    Object challenge,
    int generation,
    int turn,
    bool referencesInvalidated,
    bool cacheWiped,
  }) revokeAndConfirm({
    required Object challenge,
    required int generation,
    required int turn,
  });
}

final class ActiveStore extends EntryStore
    with StoreViews, StoreActions
    implements WakeChoice {
  @override
  final EntryBinding editDevice;
  @override
  final StoreViewsSource projections;
  @override
  final StoreActionsSource actions;
  final StoreTransactions _transactions;

  ActiveStore({
    required this.editDevice,
    required this.projections,
    required this.actions,
    required StoreTransactions transactions,
  }) : _transactions = transactions;

  int _serial = 0;
  int _cancellations = 0;
  bool _failed = false;
  bool _wakeAttached = false;
  MobileWake? _wake;

  void Function() attachWake(MobileWake wake) {
    if (_wakeAttached || !_live(_serial)) _unavailable();
    _wakeAttached = true;
    _wake = wake;
    return () {
      if (identical(_wake, wake)) _wake = null;
    };
  }

  @override
  Future<bool> chooseWake(Stamp stamp, bool allow) async {
    final wake = _wake;
    if (wake == null) return false;
    final valid = storeGuard(stamp);
    if (valid == null) return false;
    bool current() => identical(_wake, wake) && valid() && identical(_wake, wake);
    if (!current()) return false;
    final chosen = await wake.choose(allow, current);
    return current() && chosen;
  }

  bool _live(int serial) =>
      !_failed && _cancellations == 0 && serial == _serial;

  @override
  bool Function()? storeGuard(Stamp? stamp) {
    final serial = _serial;
    if (!_live(serial)) return null;
    try {
      final native = _transactions.capture(stamp);
      if (!_live(serial) || native == null) return null;
      return () {
        if (!_live(serial)) return false;
        try {
          final current = native();
          return _live(serial) && current;
        } catch (_) {
          return false;
        }
      };
    } catch (_) {
      return null;
    }
  }

  T? _guarded<T extends Object>(
    Stamp? stamp,
    T? Function() obtain, {
    bool Function(T)? current,
    void Function(T)? release,
  }) {
    final valid = storeGuard(stamp);
    if (valid == null || !valid()) return null;
    final value = obtain();
    var accepted = false;
    try {
      if (!valid() || value == null) return null;
      if (current != null) {
        final live = current(value);
        if (!valid() || !live) return null;
      }
      accepted = true;
      return value;
    } finally {
      if (!accepted && value != null) release?.call(value);
    }
  }

  @override
  int get generation => _guarded(null, () => _transactions.generation) ?? 0;

  @override
  DateTime? trustedNow() => _guarded(null, () => _transactions.trustedNow());

  @override
  TargetChange? pendingTarget(Stamp stamp) => _guarded<TargetChange>(
        stamp,
        () => _transactions.pendingTarget(stamp),
        current: (item) => item.current(),
      );

  @override
  PendingReceipt? pendingReceipt(Stamp stamp) => _guarded<PendingReceipt>(
        stamp,
        () => _transactions.pendingReceipt(stamp),
        current: (item) => item.current(),
      );

  Never _unavailable() => throw StateError('Store transaction unavailable');

  @override
  Future<List<({String key, String body})>> pendingSends(Stamp stamp) async {
    final valid = storeGuard(stamp);
    if (valid == null || !valid()) _unavailable();
    final pending = await _transactions.pendingSends(stamp);
    if (!valid()) _unavailable();
    final frozen = List<({String key, String body})>.unmodifiable(pending);
    if (!valid()) _unavailable();
    return frozen;
  }

  @override
  bool storeReceipt(Stamp stamp, String key, String originalBody,
      Map<String, Object> receipt) {
    final valid = storeGuard(stamp);
    if (valid == null || !valid()) return false;
    final frozen = Map<String, Object>.unmodifiable(receipt);
    if (!valid()) return false;
    final stored = _transactions.storeReceipt(stamp, key, originalBody, frozen);
    return valid() && stored;
  }

  @override
  ProtectedSend? bindSend(
      Stamp stamp, String method, Uri uri, String body, String key) =>
      _guarded<ProtectedSend>(
        stamp,
        () => _transactions.bindSend(stamp, method, uri, body, key),
        current: (send) => send.proof.stamp == stamp && send.proof.current(),
        release: (send) => send.release(),
      );

  @override
  SessionProof? proofFor(
      Stamp stamp, String method, Uri uri, String? body, String? key) =>
      _guarded<SessionProof>(
        stamp,
        () => _transactions.proofFor(stamp, method, uri, body, key),
        current: (proof) => proof.stamp == stamp && proof.current(),
      );

  @override
  EntryEditLease reserveEdit(
      Stamp stamp, Purpose purpose, String op, EntryAuth device) {
    if (!identical(device, editDevice)) _unavailable();
    return _guarded<EntryEditLease>(
          stamp,
          () => _transactions.reserveEdit(stamp, purpose, op, device),
          current: (lease) => lease.current(),
          release: (lease) => lease.release(),
        ) ??
        _unavailable();
  }

  @override
  EntryLogoutLease reserveLogout(Stamp stamp, String op, EntryAuth device) {
    if (!identical(device, editDevice)) _unavailable();
    return _guarded<EntryLogoutLease>(
          stamp,
          () => _transactions.reserveLogout(stamp, op, device),
          current: (lease) => lease.current(),
          release: (lease) => lease.release(),
        ) ??
        _unavailable();
  }

  @override
  void cancelAll() {
    ++_serial;
    ++_cancellations;
    try {
      _transactions.cancelAll();
    } catch (_) {
      _failed = true;
      rethrow;
    } finally {
      --_cancellations;
    }
  }

  @override
  ({
    Object challenge,
    int generation,
    int turn,
    bool referencesInvalidated,
    bool cacheWiped,
  }) revokeAndConfirm({
    required Object challenge,
    required int generation,
    required int turn,
  }) {
    ++_serial;
    ++_cancellations;
    try {
      final receipt = _transactions.revokeAndConfirm(
        challenge: challenge,
        generation: generation,
        turn: turn,
      );
      if (!identical(receipt.challenge, challenge) ||
          generation <= 0 ||
          receipt.generation != generation ||
          receipt.turn != turn ||
          !receipt.referencesInvalidated ||
          !receipt.cacheWiped) {
        _failed = true;
      }
      return receipt;
    } catch (_) {
      _failed = true;
      rethrow;
    } finally {
      --_cancellations;
    }
  }
}
