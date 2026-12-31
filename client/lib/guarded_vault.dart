part of 'guarded_device.dart';

// Durable verification and mutations belong to the protected platform vault.
// Never retry an ambiguous write on this connection.
final class GuardedVault implements RestartVault {
  final GuardedDevice _d;
  final RestartVault _v;
  final String _id;
  // Reserve operation IDs before dispatch, including across fresh bindings.
  // Only the durable provider can settle an uncertain write on rebind/restart.
  final Set<String> _spent;
  GuardedVault._(this._d, this._v, this._id, this._spent);
  bool _busy = false;
  Pending? _issued;
  Receipt? _committed;
  Stamp? _fresh;
  int _ticket = -1;
  void _check(int t) {
    if (!_d._live(t) || _id.isEmpty || _v.installation != _id || !_d._live(t))
      _deny();
  }

  @override
  String get installation {
    try {
      _check(_ticket < 0 ? _d._rev : _ticket);
      return _id;
    } catch (_) {
      _d._retire();
      _deny();
    }
  }

  @override
  bool get blocked {
    if (_busy || _fresh != null || _issued != null || _d._arm != null) {
      return true;
    }
    final clear = _d._ok(() => _v.installation == _id && !_v.blocked);
    // A failed read after the queue was cleared is NOT another pending
    // command. Detach the old Boot instead of stranding Access._pending.
    if (!clear && _d._postAck != null) _d._retire();
    return !clear;
  }

  Future<T> _one<T>(Future<T> Function(int) f) async {
    if (_busy || _d._dead) _deny();
    _busy = _d._vaultBusy = true;
    final t = _d._rev;
    try {
      _check(t);
      if (_d._postAck != null) _deny();
      final x = await _d._watch(() => f(t));
      _check(t);
      return x;
    } catch (_) {
      // Both a failed observation and an ambiguous mutation invalidate
      // this binding. No retry here, even if the underlying future finishes.
      _d._retire();
      _deny();
    } finally {
      _busy = _d._vaultBusy = false;
    }
  }

  @override
  Future<void> sealAndPromote(
    String ref, {
    required bool contacts,
    required bool eraseConfigured,
  }) => _one((t) async {
    if (ref.isEmpty ||
        ref != _d._arm ||
        contacts ||
        eraseConfigured ||
        _v.blocked ||
        _fresh != null ||
        _issued != null)
      _deny();
    _check(t);
    _d._arm = null;
    await _v.sealAndPromote(ref, contacts: false, eraseConfigured: false);
    _check(t);
    final p = await _v.head();
    _check(t);
    if (!_v.blocked ||
        p == null ||
        !p.matches(_id) ||
        _spent.contains(p.operation))
      _deny();
    _check(t);
    // Pin the authenticated head at the first read after sealing, not when
    // the transport starts. The next read must match all seven fields.
    _ticket = t;
    _issued = p;
  });
  @override
  Future<Pending?> head() => _one((t) async {
    if (_fresh != null || _d._arm != null || !_d.online) _deny();
    final p = await _v.head();
    _check(t);
    if (!_d.online ||
        (p != null) != _v.blocked ||
        p != null && (!p.matches(_id) || _spent.contains(p.operation)))
      _deny();
    if (_issued != null && (p == null || !_matches(_issued!, p))) _deny();
    _check(t);
    _ticket = t;
    _issued ??= p;
    return _issued;
  });
  bool _matches(Pending p, Pending q) =>
      q.matches(_id) &&
      q.operation == p.operation &&
      q.origin == p.origin &&
      q.oldAccount == p.oldAccount &&
      q.device == p.device &&
      q.generation == p.generation &&
      q.pinEpoch == p.pinEpoch;
  void _ready(int t) {
    _check(t);
    if (!_d.online || !_v.blocked) _deny();
    _check(t);
  }

  Future<void> _same(int t, Pending p) async {
    if (t != _ticket || !identical(p, _issued) || !p.matches(_id)) _deny();
    _ready(t);
    final q = await _v.head();
    _check(t);
    _ready(t);
    if (q == null || !_matches(p, q)) _deny();
  }

  @override
  Future<Stamp?> installFresh(Pending p, Receipt r) => _one((t) async {
    if (_fresh != null ||
        !identical(_committed, r) ||
        r.operation != p.operation ||
        r.device != p.device ||
        r.account.isEmpty ||
        r.account == p.oldAccount ||
        r.generation != p.generation + 1 ||
        r.cutoverSeq < 1 ||
        r.receipt.isEmpty)
      _deny();
    await _same(t, p);
    _ready(t);
    if (!_spent.contains(p.operation) || !_d._restartActive) _deny();
    _committed = null;
    final s = await _v.installFresh(p, r);
    _check(t);
    await _same(t, p);
    _ready(t);
    if (s == null ||
        s.account != r.account ||
        s.device != p.device ||
        s.generation != r.generation ||
        s.pinEpoch <= p.pinEpoch)
      _deny();
    _d._admit(s);
    _fresh = s;
    return s;
  });
  @override
  Future<bool> acknowledge(Pending p, Stamp s) => _one((t) async {
    if (!identical(s, _fresh)) _deny();
    await _same(t, p);
    _check(t);
    if (!_d.mayRead(s)) _deny();
    _ready(t);
    if (!await _v.acknowledge(p, s)) _deny();
    _check(t);
    final left = await _v.head();
    _check(t);
    if (_v.blocked || left != null || !_d.mayRead(s)) _deny();
    _fresh = null;
    _check(t);
    _d._postAck = s;
    _issued = null;
    _ticket = -1;
    return true;
  });
}

// One transport per binding. The authenticated host, not this in-memory
// guard, owns durable reconciliation before any new binding is issued.
final class _GuardedRestart implements RestartTransport {
  final GuardedVault _vault;
  final RestartTransport _transport;
  _GuardedRestart(this._vault, this._transport);

  @override
  Future<Receipt?> commit(
    String operation,
    Map<String, Object> body,
    String id,
  ) => _vault._one((t) async {
    final p = _vault._issued;
    if (p == null ||
        _vault._fresh != null ||
        _vault._d._restartActive ||
        operation != 'restartAccount' ||
        id != p.operation ||
        body.length != 3 ||
        body['operation_id'] != p.operation ||
        body['generation'] is! int ||
        body['generation'] != p.generation ||
        body['protected_authorization'] != p.origin ||
        p.operation.runes.length > 256 ||
        p.origin.runes.length > 8192)
      _deny();
    await _vault._same(t, p);
    _vault._ready(t);
    // No yield between the fence and dispatch. An error, null, lost
    // reply or ended binding leaves the result unknown, NOT cancelled.
    if (!_vault._spent.add(p.operation)) _deny();
    _vault._d._restartActive = true;
    final r = await _transport.commit('restartAccount', {
      'operation_id': p.operation,
      'generation': p.generation,
      'protected_authorization': p.origin,
    }, p.operation);
    _vault._check(t);
    if (r == null ||
        r.operation != p.operation ||
        r.device != p.device ||
        r.account.isEmpty ||
        r.account == p.oldAccount ||
        r.generation != p.generation + 1 ||
        r.cutoverSeq < 1 ||
        r.receipt.isEmpty)
      _deny();
    await _vault._same(t, p);
    _vault._ready(t);
    _vault._committed = r;
    return r;
  });
}
