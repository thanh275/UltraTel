import 'dart:async';
import 'dart:typed_data';

import 'viewer.dart';
import 'view_chain.dart';
import 'decode_proof.dart';

abstract interface class ViewerDevice {
  // Consume each borrowed block before the next pull. Authenticate the entire
  // input before exposing content. Never start playback during decoding.
  Future<DecodeProof> root(
    Stream<Uint8List> ciphertext,
    ViewAccess access,
    Object token,
    int entries,
    int limit,
  );
  Future<DecodeProof> child(
    ViewAccess access,
    Object token,
    List<String> lineage,
    Child child,
    int entries,
    int limit,
  );
  bool allows(ViewAccess access, List<String> lineage);
  void play(
    ViewAccess access,
    List<String> lineage,
    Player action,
    double amount,
  );
  Future<void> exportToApp(ViewAccess access, List<String> lineage);
  // Synchronously and idempotently cancel decoding, playback and sharing
  // for this token only, including work awaiting native completion.
  void wipe(Object token);
}

/// An adapter tracking its own lineage stages decoded frames until the
/// independent chain has accepted the exact receipt.
abstract interface class StagedViewerDevice implements ViewerDevice {
  void adopt(Object token, DecodeProof proof);
}

/// Detach the caller from a stalled provider on loss. Late errors remain
/// observed and no cancelled result can install a frame.
final class ViewerStop {
  final _cut = Completer<void>();
  void stop() {
    if (!_cut.isCompleted) _cut.complete();
  }

  Future<T> wait<T>(Future<T> value) => Future.any<T>([
    value,
    _cut.future.then<T>((_) => throw StateError('Retired viewer operation')),
  ]);
}

/// A one-use listener with synchronous cancellation, including a cut inside
/// listen itself. Never await provider cancellation, which may be waiting
/// for a network read. A borrowed block cannot be queued across a pause.
final class ViewerInput {
  StreamSubscription<Uint8List>? _source;
  bool _started = false, _stopped = false, _paused = false;
  void _cancel(StreamSubscription<Uint8List> source) {
    try {
      source.cancel().ignore();
    } catch (_) {}
  }

  void stop() {
    _stopped = true;
    final source = _source;
    _source = null;
    if (source != null) _cancel(source);
  }

  void pause() {
    if (_stopped || _paused) return;
    _paused = true;
    _source?.pause();
  }

  void resume() {
    if (_stopped || !_paused) return;
    _paused = false;
    _source?.resume();
  }

  void listen(
    Stream<Uint8List> stream,
    void Function(Uint8List) block,
    void Function() complete,
    void Function() failed,
  ) {
    if (_stopped) return;
    if (_started) throw StateError('Duplicate ciphertext subscription');
    _started = true;
    var attaching = true, done = false, delivering = false;
    void fail() {
      if (_stopped) return;
      // The owner drops its grant before calling out to cancellation.
      try {
        failed();
      } finally {
        stop();
      }
    }

    void finish() {
      if (_stopped) return;
      _source = null;
      _stopped = true;
      try {
        complete();
      } catch (_) {
        failed();
      }
    }

    try {
      final subscription = stream.listen(
        (bytes) {
          if (_stopped) return;
          if (delivering || done || _paused) {
            fail();
            return;
          }
          delivering = true;
          try {
            block(bytes);
          } catch (_) {
            fail();
          } finally {
            delivering = false;
          }
        },
        onError: (Object _) => fail(),
        onDone: () {
          if (_stopped) return;
          if (done || delivering) {
            fail();
            return;
          }
          done = true;
          if (!attaching) finish();
        },
      );
      attaching = false;
      if (_stopped) {
        _cancel(subscription);
        return;
      }
      _source = subscription;
      if (done) {
        finish();
      } else if (_paused) {
        subscription.pause();
      }
    } catch (_) {
      fail();
    }
  }
}

final class _Decode {
  final Object token = Object();
  final signal = ViewerStop();
  final input = ViewerInput();
  bool installed = false, complete = false;
  StreamController<Uint8List>? output;
  void stop() {
    signal.stop();
    input.stop();
    final target = output;
    output = null;
    // A synchronous controller cannot be closed while delivering a block.
    // The input is already fenced. This only unblocks a passive listener.
    if (target != null)
      scheduleMicrotask(() {
        if (!target.isClosed) target.close().ignore();
      });
  }
}

final class ScopedViewer implements MemoryViewer {
  final ViewerDevice device;
  ViewChain? _chain;
  _Decode? _pending;
  ViewerStop? _sharing;
  void Function()? _detach;
  bool _checking = false, _retiring = false, _failed = false;
  int _calls = 0;

  ScopedViewer(this.device);

  bool get _blocked => _failed || _retiring || _checking || _calls != 0;

  T _call<T>(T Function() invoke) {
    ++_calls;
    try {
      return invoke();
    } finally {
      --_calls;
    }
  }

  void _wipe(Object token) {
    try {
      device.wipe(token);
    } catch (_) {
      _failed = true;
    }
  }

  void _retire(ViewChain chain) {
    if (!identical(chain, _chain)) return;
    _retiring = true;
    final pending = _pending, share = _sharing, detach = _detach;
    _chain = null;
    _pending = null;
    _sharing = null;
    _detach = null;
    try {
      try {
        detach?.call();
      } catch (_) {
        _failed = true;
      }
      share?.stop();
      pending?.stop();
      try {
        chain.access.revoke();
      } catch (_) {
        _failed = true;
      }
      if (pending != null && !pending.installed) _wipe(pending.token);
      chain.retire(_wipe);
    } finally {
      _retiring = false;
    }
  }

  bool _live(ViewChain chain) =>
      identical(_chain, chain) && chain.live && identical(_chain, chain);

  bool _same(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return a.length == b.length;
  }

  bool _granted(ViewChain chain, List<String> handles) {
    if (_checking || !identical(_chain, chain)) return false;
    _checking = true;
    try {
      return _live(chain) &&
          _same(chain.handles, handles) &&
          device.allows(chain.access, handles) &&
          _live(chain) &&
          _same(chain.handles, handles);
    } catch (_) {
      return false;
    } finally {
      _checking = false;
    }
  }

  void _require(ViewChain chain, List<String> handles) {
    if (!_granted(chain, handles)) {
      _retire(chain);
      throw StateError('Inactive view grant');
    }
  }

  void _attempt(ViewChain chain, _Decode job, List<String> handles) {
    if (!identical(_pending, job) || !identical(_chain, chain)) {
      throw StateError('Inactive decode');
    }
    _require(chain, handles);
    if (!identical(_pending, job)) throw StateError('Inactive decode');
  }

  // Own the *actual* upstream subscription. Cancelling an async generator
  // wrapped around an await-for would wait for its next event indefinitely.
  Stream<Uint8List> _checked(
    Stream<Uint8List> stream,
    ViewChain chain,
    _Decode job,
    List<String> handles,
  ) {
    var received = false, short = false;
    void fail() => _retire(chain);
    void invoke(void Function() action) {
      try {
        _call(action);
      } catch (_) {
        fail();
      }
    }

    final output = StreamController<Uint8List>(sync: true);
    job.output = output;
    output.onCancel = () {
      if (!job.complete) fail();
      job.input.stop();
    };
    void change(void Function() apply) => invoke(() {
      _attempt(chain, job, handles);
      apply();
      if (!job.complete) _attempt(chain, job, handles);
    });
    output.onPause = () => change(job.input.pause);
    output.onResume = () => change(job.input.resume);
    output.onListen = () {
      // Complete the downstream listen handoff before even a synchronous
      // upstream can emit a borrowed block, report loss or finish.
      scheduleMicrotask(
        () => invoke(() {
          _attempt(chain, job, handles);
          job.input.listen(
            stream,
            (block) {
              _attempt(chain, job, handles);
              if (short || block.isEmpty || block.length > SealedBlock.size) {
                throw StateError('Invalid encrypted block');
              }
              received = true;
              short = block.length < SealedBlock.size;
              output.add(block);
              _attempt(chain, job, handles);
            },
            () {
              _attempt(chain, job, handles);
              if (!received) throw StateError('Empty encrypted stream');
              job.complete = true;
              output.close().ignore();
            },
            fail,
          );
          if (!job.complete) _attempt(chain, job, handles);
        }),
      );
    };
    return output.stream;
  }

  @override
  Future<FileView> stream(
    Stream<Uint8List> ciphertext, {
    required ViewAccess access,
    required bool autoplay,
    required int entries,
    required int limit,
  }) async {
    if (autoplay ||
        _chain != null ||
        _blocked ||
        entries < 0 ||
        entries > Viewer.maxEntries ||
        limit < 1 ||
        limit > Viewer.maxOutput) {
      throw StateError('Invalid viewer open');
    }
    final chain = ViewChain(access), job = _Decode();
    _chain = chain;
    _pending = job;
    final handles = chain.handles;
    try {
      final detach = _call(() => access.onCut(() => _retire(chain)));
      if (!identical(_chain, chain)) {
        detach();
        throw StateError('Inactive viewer open');
      }
      _detach = detach;
      _attempt(chain, job, handles);
      final input = _checked(ciphertext, chain, job, handles);
      final pending = _call(
        () => device.root(input, access, job.token, entries, limit),
      );
      final proof = await job.signal.wait(pending);
      _attempt(chain, job, handles);
      if (!job.complete) throw StateError('Incomplete encrypted stream');
      return _install(chain, job, proof, entries, limit);
    } catch (_) {
      _retire(chain);
      rethrow;
    }
  }

  FileView _install(
    ViewChain chain,
    _Decode job,
    DecodeProof proof,
    int entries,
    int limit, {
    Child? expected,
  }) {
    final view = _call(
      () => chain.add(proof, job.token, entries, limit, expected: expected),
    );
    job.installed = true;
    void held() {
      if (!identical(job, _pending) ||
          !_live(chain) ||
          !identical(job, _pending)) {
        throw StateError('Expired view handoff');
      }
    }

    _call(() {
      held();
      final target = device;
      if (target is StagedViewerDevice) target.adopt(job.token, proof);
      held();
    });
    _pending = null;
    _require(chain, chain.handles);
    return view;
  }

  ViewChain _leaf(ViewAccess access, String handle) {
    final chain = _chain;
    if (chain == null ||
        _blocked ||
        _pending != null ||
        _sharing != null ||
        !identical(chain.access, access) ||
        chain.current?.handle != handle) {
      throw StateError('Invalid viewer leaf');
    }
    return chain;
  }

  @override
  Future<FileView> extract(
    String handle,
    String id, {
    required ViewAccess access,
    required int limit,
    required int entries,
  }) async {
    final chain = _leaf(access, handle);
    final handles = chain.handles;
    final job = _Decode();
    _pending = job;
    try {
      _attempt(chain, job, handles);
      final child = _call(() => chain.reserve(handle, id, entries, limit));
      _attempt(chain, job, handles);
      final pending = _call(
        () => device.child(access, job.token, handles, child, entries, limit),
      );
      final proof = await job.signal.wait(pending);
      _attempt(chain, job, handles);
      return _install(chain, job, proof, entries, limit, expected: child);
    } catch (_) {
      _retire(chain);
      rethrow;
    }
  }

  @override
  bool allows(ViewAccess access, List<String> lineage) {
    final chain = _chain;
    if (chain == null || _blocked || !identical(chain.access, access))
      return false;
    final handles = chain.handles;
    _checking = true;
    try {
      if (!_same(handles, lineage)) return false;
    } catch (_) {
      return false;
    } finally {
      _checking = false;
    }
    if (_granted(chain, handles)) return true;
    _retire(chain);
    return false;
  }

  @override
  void play(ViewAccess access, String handle, Player action, double amount) {
    final chain = _leaf(access, handle);
    final handles = chain.handles;
    _require(chain, handles);
    try {
      _call(() => device.play(access, handles, action, amount));
      _require(chain, handles);
    } catch (_) {
      _retire(chain);
      rethrow;
    }
  }

  @override
  Future<void> exportToApp(ViewAccess access, String handle) async {
    final chain = _leaf(access, handle);
    final handles = chain.handles;
    _require(chain, handles);
    final stop = ViewerStop();
    _sharing = stop;
    try {
      await stop.wait(_call(() => device.exportToApp(access, handles)));
      _require(chain, handles);
    } catch (_) {
      _retire(chain);
      rethrow;
    } finally {
      if (identical(stop, _sharing)) _sharing = null;
    }
  }

  @override
  void discard(ViewAccess access, String handle) {
    final chain = _chain;
    if (chain != null &&
        identical(chain.access, access) &&
        chain.handles.contains(handle)) {
      _retire(chain);
    }
  }

  @override
  void stopAndWipe() {
    final chain = _chain;
    if (chain != null) _retire(chain);
  }
}
