import '../chat/session.dart';
import '../sync/cursor.dart' show Visibility;
import 'dart:async' show Zone;

enum HeaderAction { back, profile, voice, video, menu }

enum Stage { sending, accepted, delivered, read, failed }

enum Tool {
  reaction,
  reply,
  copy,
  forward,
  edit,
  pin,
  unpin,
  save,
  select,
  details,
  delete,
}

enum Attachment { library, camera, file, contact, location, poll }

enum Recording { idle, holding, locked, paused, review }

enum Batch { forward, delete, copyText, save }

abstract interface class AudioPort {
  void begin();
  void discard();
  void pause();
  void resume();
  void listen();
  void finishAndSend();
  void seek(Duration position);
  void speed(double rate);
  void earpiece(bool enabled);
  void next();
}

// The callback belongs only to the recording opened by this call.
abstract interface class ObservedAudioPort implements AudioPort {
  void beginObserved(void Function() lost);
}

final class Voice {
  final ChatSession session;
  Object? _recording;
  bool Function()? _admitted;
  void Function()? _interrupted;
  Object? get recordingId => _recording;
  final AudioPort audio;
  Recording state = Recording.idle;
  Duration duration = Duration.zero;
  // Keep estimates separate from captured samples. Even a shorter first
  // sample must be accepted after a stretch of unsampled recording.
  final _recordedTime = Stopwatch();
  bool get hasMeasuredDuration => duration > Duration.zero;
  Duration get timelineDuration =>
      hasMeasuredDuration ? duration : _recordedTime.elapsed;
  Duration _reviewPosition = Duration.zero;
  double _reviewRate = 1.0;
  Duration get reviewPosition {
    final end = timelineDuration;
    return _reviewPosition > end ? end : _reviewPosition;
  }
  double get reviewRate => _reviewRate;
  final List<double> wave = [];
  // The command can be cancelled synchronously inside an AudioPort call.
  int _turn = 0;
  late int _epoch;
  bool _busy = false, _discarding = false;
  Voice(this.session, this.audio) {
    _epoch = session.epoch;
    session.attach(cancel);
  }

  bool _owns(int n) => !_discarding && n == _turn && _epoch == session.epoch;
  bool _open(int n) {
    if (!_owns(n) || !session.open || !_owns(n)) return false;
    final check = _admitted;
    return (check == null || check()) && _owns(n);
  }

  bool _command(bool Function(int) body) {
    if (_busy || _discarding || _epoch != session.epoch) return false;
    // Invalidate any sample or gesture still checking a previous command.
    final n = ++_turn;
    _busy = true;
    try {
      return body(n) && _owns(n);
    } catch (_) {
      if (!_owns(n)) return false;
      rethrow;
    } finally {
      _busy = false;
    }
  }

  // Only the initiating command may publish a recording state. The cleanup
  // registered with the session, or an explicit cancel, wins over it.
  bool _move(int n, void Function() invoke, Recording next) {
    if (!_open(n)) return false;
    invoke();
    if (!_owns(n)) return false;
    var allowed = false;
    try {
      allowed = _open(n);
      if (allowed) {
        state = next;
        if (next == Recording.holding) _recordedTime.reset();
        if (next == Recording.holding || next == Recording.locked) {
          _recordedTime.start();
        } else {
          _recordedTime.stop();
        }
      }
      return allowed;
    } finally {
      if (!allowed && _owns(n)) cancel();
    }
  }

  bool start(
    bool microphoneAllowed, {
    void Function()? interrupted,
    bool Function()? admitted,
  }) {
    return _command((n) {
      if (!microphoneAllowed || state != Recording.idle || !_open(n)) {
        return false;
      }
      final id = Object(), port = audio;
      _recording = id;
      _admitted = admitted;
      _interrupted = interrupted;
      void lost() {
        if (!identical(_recording, id)) return;
        ++_turn;
        final notify = _interrupted;
        // A provider may report loss outside a command. Keep the same
        // exclusion as discard until even a reentrant notification returns.
        _discarding = true;
        _reset();
        try {
          notify?.call();
        } finally {
          _epoch = session.epoch;
          _discarding = false;
        }
      }

      void begin() {
        if (port is ObservedAudioPort) {
          port.beginObserved(lost);
        } else {
          port.begin();
        }
      }

      var started = false;
      try {
        started = _move(n, begin, Recording.holding);
        return started;
      } finally {
        if (!started && identical(_recording, id)) _reset();
      }
    });
  }

  void sample(Duration elapsed, double level) {
    final n = _turn;
    if (_open(n) &&
        (state == Recording.holding || state == Recording.locked) &&
        elapsed >= duration) {
      duration = elapsed;
      wave.add(level.clamp(0, 1).toDouble());
      if (wave.length > 240) wave.removeAt(0);
    }
  }

  void swipeLeft() {
    cancel();
  }

  void swipeUp() {
    final n = _turn;
    if (!_busy && _open(n) && state == Recording.holding) state = Recording.locked;
  }

  void release() {
    if (state == Recording.holding) sendVoice();
  }

  void togglePause() {
    _command((n) {
      if (state == Recording.locked) return _move(n, audio.pause, Recording.paused);
      if (state == Recording.paused || state == Recording.review) {
        return _move(n, audio.resume, Recording.locked);
      }
      return false;
    });
  }

  void review() {
    _command((n) {
      if (state == Recording.locked && !_move(n, audio.pause, Recording.paused)) {
        return false;
      }
      return state == Recording.paused && _move(n, audio.listen, Recording.review);
    });
  }

  void seekReview(Duration delta) {
    _command((n) {
      if (!_open(n) || state != Recording.review) return false;
      final end = timelineDuration;
      final target = reviewPosition + delta;
      final position = target.isNegative ? Duration.zero :
          target > end ? end : target;
      audio.seek(position);
      if (!_open(n) || state != Recording.review) return false;
      _reviewPosition = position;
      return true;
    });
  }

  void setReviewRate(double rate) {
    if (!{1.0, 1.5, 2.0}.contains(rate)) return;
    _command((n) {
      if (!_open(n) || state != Recording.review) return false;
      audio.speed(rate);
      if (!_open(n) || state != Recording.review) return false;
      _reviewRate = rate;
      return true;
    });
  }

  void sendVoice() {
    _command((n) {
      if (!_open(n)) {
        if (_owns(n)) cancel();
        return false;
      }
      if (state == Recording.idle) return false;
      try {
        audio.finishAndSend();
        return true;
      } finally {
        if (_owns(n)) _reset();
      }
    });
  }

  void playback(
    Duration position,
    double rate,
    bool nearEar,
    bool supportsProximity,
    bool ended,
  ) {
    if (position.isNegative || !{1.0, 1.5, 2.0}.contains(rate)) return;
    _command((n) {
      if (!_open(n) || state != Recording.idle || _recording != null) return false;
      audio.seek(position);
      if (!_open(n)) return false;
      audio.speed(rate);
      if (!_open(n)) return false;
      audio.earpiece(supportsProximity && nearEar);
      if (ended && _open(n)) audio.next();
      return true;
    });
  }

  void _reset() {
    _recording = null;
    _admitted = null;
    _interrupted = null;
    state = Recording.idle;
    _recordedTime
      ..stop()
      ..reset();
    duration = Duration.zero;
    _reviewPosition = Duration.zero;
    _reviewRate = 1.0;
    wave.clear();
  }

  void cancel() {
    ++_turn;
    final notify = _interrupted;
    _reset();
    if (_discarding) return;
    _discarding = true;
    try {
      audio.discard();
    } finally {
      try {
        notify?.call();
      } finally {
        _epoch = session.epoch;
        _discarding = false;
      }
    }
  }
}

// Only a validated rejection of this HTTP request, not a timeout, 409,
// gateway failure or an unauthenticated error body. Never carries content.
final class SendRefusal implements Exception {
  final int status;
  const SendRefusal(this.status);
  bool get definitive => const {401, 403, 404, 422, 429}.contains(status);
}

// A local reference to one submission, never a transport credential.
// It cannot be reconstructed from a draft revision or plaintext.
final class SendSlot {
  final String id, room;
  final int? savedRevision;
  bool _dismissed = false;
  SendSlot(this.id, this.room, this.savedRevision);
}

final class Pending {
  final String clientId;
  final Map<String, Object> fields;
  Stage status = Stage.sending;
  Object? _scope;
  SendSlot? _slot;
  bool Function(int)? _authority;
  bool _authorized(int generation) {
    try {
      return _authority?.call(generation) == true;
    } catch (_) {
      return false;
    }
  }
  bool _unconfirmed = false, _busy = false;
  Pending(this.clientId, Map<String, Object> body)
    : fields = Map.unmodifiable(body);
}

final class MessageController {
  final ChatSession session;
  final Voice voice;
  final Map<String, (Pending, int)> _pending = {};
  final Set<String> _selection = {};
  final List<String> _jumpStack = [];
  int _view = 0, _batch = 0, _navigation = 0;
  late int _epoch;
  MessageController(this.session, AudioPort audio)
    : voice = Voice(session, audio) {
    _epoch = session.epoch;
    session.attach(reset);
  }
  int? _selectedGeneration, _stackGeneration;

  int? _generation() {
    final source = session.transport;
    try {
      if (source is! Visibility || !session.open) return null;
      final rights = source as Visibility;
      final value = rights.generation;
      return session.open && value == rights.generation ? value : null;
    } catch (_) {
      return null;
    }
  }

  bool _holds(int epoch, int view, int? generation) =>
      generation != null && generation == _generation() && epoch == _epoch &&
      epoch == session.epoch && view == _view;

  void reset() {
    _selectedGeneration = _stackGeneration = null;
    _epoch = session.epoch;
    ++_view;
    ++_batch;
    ++_navigation;
    _pending.clear();
    _selection.clear();
    _jumpStack.clear();
  }

  bool showSend(String text, int attachments) =>
      session.open && (text.trim().isNotEmpty || attachments > 0);
  List<Attachment> attachments(bool group) => session.open
      ? [
          for (final a in Attachment.values)
            if (group || a != Attachment.poll) a,
        ]
      : const [];
  bool canInsert(
    Attachment a, {
    required bool group,
    required bool permitted,
    required bool desktopInput,
    required bool supportsDrop,
  }) =>
      permitted &&
      attachments(group).contains(a) &&
      (!desktopInput || supportsDrop);
  String insertEmoji(String field, String emoji, int start, int end) =>
      session.open ? field.replaceRange(start, end, emoji) : '';
  List<HeaderAction> headerActions(String kind, bool canCall) {
    if (!session.open) return const [];
    final social = kind == 'direct' || kind == 'group';
    return [
      HeaderAction.back,
      if (social) HeaderAction.profile,
      if (social && canCall) ...[HeaderAction.voice, HeaderAction.video],
      HeaderAction.menu,
    ];
  }

  List<String> pinned(
    Iterable<String> newestFirst,
    bool Function(String) canStillView,
  ) {
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen);
    try {
      if (!live()) return const [];
      final result = <String>{};
      for (final id in newestFirst) {
        if (!live()) return const [];
        final allowed = canStillView(id);
        if (!live()) return const [];
        if (allowed) result.add(id);
      }
      return live() ? List<String>.unmodifiable(result) : const [];
    } catch (_) {
      try {
        if (!live()) return const [];
      } catch (_) {
        return const [];
      }
      rethrow;
    }
  }

  Future<Map<String, Object>?> header(String room) async {
    final epoch = session.epoch, view = _view;
    final transport = session.transport;
    if (room.isEmpty || transport is! Visibility) return null;
    final rights = transport as Visibility;
    final int gen;
    try {
      if (!session.open || epoch != session.epoch || view != _view) return null;
      gen = rights.generation;
    } catch (_) {
      return null;
    }
    bool live() => session.open && gen == rights.generation &&
        session.epoch == epoch && _epoch == epoch && view == _view;
    try {
      if (!live()) return null;
      final result = await session.submit<Map<String, Object>>('chatHeader', {
        'id': room,
      }, write: false);
      return live() ? result : null;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  Map<String, Object> bubble(
    String author,
    String? previous,
    String me,
    String wallpaper,
    bool dark,
    bool edited, {
    bool removed = false,
  }) {
    if (!session.open) return const {};
    if (removed) return const {'label': 'Tin nhắn này đã bị xóa'};
    return {
      'glass': true,
      'own': author == me,
      'join': author == previous,
      'wallpaper': wallpaper,
      'dark': dark,
      if (edited) 'label': 'Đã chỉnh sửa',
    };
  }

  Future<bool> send(
    String id,
    String room,
    String kind,
    String sealedRef,
    int revision, {
    int? draftVersion,
    SendSlot? slot,
    String? objectRef,
    String? quoteId,
    int? quoteVersion,
    String? excerpt,
  }) async {
    final scope = Zone.current[this];
    final caller = scope is bool Function(int)? Function() ? scope() : null;
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    if (gen == null || !_holds(epoch, view, gen) ||
        caller != null && !caller(gen) ||
        id.isEmpty ||
        room.isEmpty ||
        sealedRef.isEmpty || revision < 0 ||
        quoteId == '' || excerpt == '' || quoteVersion != null && quoteVersion < 1 ||
        _pending.containsKey(id))
      return false;
    if (!{
      'text',
      'image',
      'video',
      'file',
      'voice',
      'location',
      'contact',
      'poll',
    }.contains(kind))
      return false;
    if ((quoteId == null) != (excerpt == null) ||
        (quoteId == null) != (quoteVersion == null))
      return false;
    final media = {'image', 'video', 'voice', 'file'}.contains(kind);
    if (media != (objectRef != null) ||
        objectRef == '' ||
        draftVersion != null && draftVersion < 1)
      return false;
    if (slot != null && (slot._dismissed || slot.id != id || slot.room != room ||
        kind != 'text' || slot.savedRevision != draftVersion)) return false;
    final bound = session.gate.bindProjection();
    final entry = Pending(id, {
      'client_message_id': id,
      'chat': room,
      'kind': kind,
      'envelope': sealedRef,
      'revision': revision,
      if (objectRef != null) 'object_ref': objectRef,
      if (draftVersion != null) 'draft_version': draftVersion,
      if (quoteId != null) 'quote_id': quoteId,
      if (quoteVersion != null) 'quote_version': quoteVersion,
      if (excerpt != null) 'quote_envelope': excerpt,
    });
    entry._slot = slot;
    entry._authority = bound;
    return _attempt(entry, gen, epoch, view, beforeSend: caller);
  }

  // M2 sendMessageResult, never an acknowledgement of delivery or reading.
  bool _accepted(Object response) {
    if (response is! Map) return false;
    final fields = Map<Object?, Object?>.of(response);
    const keys = {'message_id', 'event_id', 'seq', 'revision', 'sent_at', 'expires_at'};
    bool text(Object? value) => value is String && value.isNotEmpty;
    final seq = fields['seq'], version = fields['revision'];
    return fields.keys.every(keys.contains) && text(fields['message_id']) &&
        text(fields['event_id']) && text(fields['sent_at']) &&
        seq is int && seq > 0 && version is int && version >= 0 &&
        (!fields.containsKey('expires_at') || text(fields['expires_at']));
  }

  Future<bool> _attempt(Pending entry, int gen, int epoch, int view,
      {bool retrying = false, bool Function(int)? beforeSend}) async {
    final id = entry.clientId;
    bool owns() => _holds(epoch, view, gen) && entry._authorized(gen) &&
        identical(_pending[id]?.$1, entry) && _pending[id]?.$2 == gen &&
        epoch == session.epoch && view == _view;
    if (retrying) {
      if (!owns() || entry._busy ||
          entry.status != Stage.failed && !entry._unconfirmed) return false;
    } else {
      if (!_holds(epoch, view, gen) ||
          beforeSend != null && !beforeSend(gen) ||
          epoch != session.epoch || view != _view || _pending.containsKey(id)) {
        return false;
      }
      _pending[id] = (entry, gen);
    }
    entry._busy = true;
    final prior = entry.status, uncertain = entry._unconfirmed;
    entry.status = Stage.sending;
    entry._unconfirmed = false;
    bool submitted = false, accepted = false, refused = false;
    try {
      try {
        final confirmed = await session.withSession<bool>((scope) async {
          if (!scope.valid || scope.generation != gen ||
              entry._scope != null && !identical(entry._scope, scope) ||
              entry.fields['client_message_id'] != id || !owns() ||
              beforeSend != null && !beforeSend(gen) ||
              entry._slot?._dismissed == true || !scope.valid ||
              entry.status != Stage.sending || epoch != session.epoch || view != _view) {
            return false;
          }
          entry._scope = scope;
          submitted = true;
          // Manual retry only: freeze the original body and Idempotency-Key.
          // CommitOnce consults Previous under the current authenticated actor.
          try {
            final result = await session.transport.request<Object>(
              scope, 'sendMessage', entry.fields, id,
            );
            return _accepted(result);
          } on SendRefusal catch (e) {
            refused = e.definitive;
            return false;
          }
        });
        accepted = confirmed == true;
        if (confirmed == null) refused = false;
      } catch (_) {
        // No response is not proof of refusal. Do not schedule a replay.
        refused = false;
      }
      if (!owns()) return false;
      if (entry.status != Stage.sending) return entry.status != Stage.failed;
      if (!submitted) {
        if (!retrying) {
          _pending.remove(id);
        } else {
          entry.status = prior;
          entry._unconfirmed = uncertain;
        }
        return false;
      }
      // Refusal of a retry does not disprove an earlier commit.
      entry._unconfirmed = !accepted && (uncertain || !refused);
      entry.status = accepted ? Stage.accepted :
          entry._unconfirmed ? Stage.sending : Stage.failed;
      return accepted;
    } finally {
      entry._busy = false;
    }
  }

  // This detaches a local control. It cannot cancel a server commit.
  void dismiss(SendSlot slot) {
    if (identical(_pending[slot.id]?.$1._slot, slot)) slot._dismissed = true;
  }

  Stage? statusFor(SendSlot slot, String room) {
    final item = _pending[slot.id];
    if (item == null || slot.room != room || item.$1.fields['chat'] != room ||
        !identical(item.$1._slot, slot) || item.$1._scope == null) return null;
    final result = status(slot.id);
    return !slot._dismissed && identical(_pending[slot.id]?.$1, item.$1) ? result : null;
  }

  Future<bool> retry(String id, {SendSlot? slot, bool Function()? current}) async {
    final item = _pending[id];
    if (item == null || item.$1._busy || !identical(item.$1._slot, slot) ||
        slot != null && (current == null || statusFor(slot, slot.room) == null)) return false;
    return _attempt(item.$1, item.$2, session.epoch, _view, retrying: true,
        beforeSend: current == null ? null : (_) => current());
  }

  Stage? status(String id) {
    final item = _pending[id];
    if (item == null || !_holds(session.epoch, _view, item.$2) ||
        !item.$1._authorized(item.$2) ||
        !identical(item.$1, _pending[id]?.$1)) return null;
    return item.$1.status;
  }
  void advance(String id, Stage next) {
    final item = _pending[id];
    if (item == null || item.$1._scope == null ||
        !_holds(session.epoch, _view, item.$2) ||
        !item.$1._authorized(item.$2) ||
        !identical(item.$1, _pending[id]?.$1) ||
        next == Stage.sending ||
        next == Stage.failed)
      return;
    final e = item.$1;
    if (e.status == Stage.failed || next.index > e.status.index) {
      e._unconfirmed = false;
      e.status = next;
    }
  }

  Future<bool> receipt(
    String room,
    String id,
    int version,
    String operation, {
    required bool read,
    required bool preview,
    required bool pairAllowed,
  }) async {
    if (preview || read && !pairAllowed) return false;
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen);
    if (!live()) return false;
    try {
      final ack = await session.submit<bool>('messageReceipt', {
          'id': id,
          'chat': room,
          'receipt': read ? 'read' : 'delivered',
          'revision': version,
        }, id: operation);
      return ack == true && live();
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  List<Tool> menuFor({
    required bool mine,
    required bool writable,
    required bool canPin,
    required bool pinned,
    required bool editable,
    required bool hasText,
    required DateTime sent,
    required DateTime server,
  }) {
    if (!session.open) return const [];
    return [
      if (writable) ...[Tool.reaction, Tool.reply],
      if (hasText) Tool.copy,
      Tool.forward,
      if (writable &&
          mine &&
          editable &&
          !server.isBefore(sent) &&
          server.difference(sent) < const Duration(hours: 24))
        Tool.edit,
      if (canPin) (pinned ? Tool.unpin : Tool.pin),
      Tool.save,
      Tool.select,
      Tool.details,
      Tool.delete,
    ];
  }

  Future<bool> interact(
    String room,
    String id,
    int revision,
    String op,
    String action, {
    String? emoji,
    String? scope,
  }) async {
    if (!{'react', 'pin', 'unpin'}.contains(action)) return false;
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen);
    if (!live()) return false;
    try {
      final ack = await session.submit<bool>('messageAction', {
          'chat': room,
          'id': id,
          'action': action,
          'revision': revision,
          if (action == 'react') 'emoji': emoji ?? '❤️',
          if (scope != null) 'visibility': scope,
        }, id: op);
      return ack == true && live();
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  String? excerpt(String text, int start, int end) =>
      session.open && start >= 0 && end > start && end <= text.length
      ? text.substring(start, end)
      : null;
  String? jump(String from, String to, bool Function(String) allowed) {
    final epoch = session.epoch, view = _view, turn = ++_navigation;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen) && turn == _navigation;
    try {
      if (!live() || !allowed(to) || !live()) return null;
      if (_stackGeneration != gen) _jumpStack.clear();
      _stackGeneration = gen;
      _jumpStack.add(from);
      return to;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  String? back(bool Function(String) allowed) {
    final epoch = session.epoch, view = _view, turn = ++_navigation;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen) && turn == _navigation;
    try {
      while (live() && _stackGeneration == gen && _jumpStack.isNotEmpty) {
        final id = _jumpStack.last;
        final ok = allowed(id);
        if (!live()) return null;
        _jumpStack.removeLast();
        if (ok) return id;
      }
      return null;
    } catch (_) {
      try {
        if (!live()) return null;
      } catch (_) {
        return null;
      }
      rethrow;
    }
  }

  Future<bool> edit(
    String id,
    String room,
    String ref,
    int revision,
    String operation,
  ) async {
    if (ref.isEmpty) return false;
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen);
    if (!live()) return false;
    try {
      final ack = await session.submit<bool>('editMessage', {
          'chat': room,
          'id': id,
          'envelope': ref,
          'revision': revision,
        }, id: operation);
      return ack == true && live();
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<bool> forward(
    String source,
    String room,
    String dest,
    int version,
    String ref,
    String op, {
    bool showAuthor = false,
    String? reference,
  }) async {
    final epoch = session.epoch, view = _view;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen);
    if (!live()) return false;
    try {
      final ack = await session.submit<bool>('copyMessage', {
          'id': source,
          'chat': room,
          'target': dest,
          'revision': version,
          'client_message_id': op,
          'envelope': ref,
          'show_author': showAuthor,
          if (reference != null) 'reference': reference,
        }, id: op);
      return ack == true && live();
    } catch (_) {
      try {
        if (!live()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  int selection(List<String> ordered, int start, int end, bool select) {
    final epoch = session.epoch, view = _view;
    var turn = _batch;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen) && turn == _batch;
    try {
      if (!live()) return 0;
      final length = ordered.length;
      if (!live()) return 0;
      if (start < 0 || end < 0 || start >= length || end >= length) {
        return _selectedGeneration == gen ? _selection.length : 0;
      }
      turn = ++_batch;
      final ids = <String>[];
      for (var i = start < end ? start : end;
          i <= (start > end ? start : end); i++) {
        final id = ordered[i];
        if (!live()) return 0;
        ids.add(id);
      }
      if (_selectedGeneration != gen) _selection.clear();
      _selectedGeneration = gen;
      if (select) {
        _selection.addAll(ids);
      } else {
        _selection.removeAll(ids);
      }
      return _selection.length;
    } catch (_) {
      try {
        if (!live()) return 0;
      } catch (_) {
        return 0;
      }
      rethrow;
    }
  }

  Future<int> applySelected(
    Batch action,
    Future<bool> Function(String, Batch) allowedAndApply,
  ) async {
    final epoch = session.epoch, view = _view, turn = ++_batch;
    final gen = _generation();
    bool live() => _holds(epoch, view, gen) && turn == _batch &&
        _selectedGeneration == gen;
    var done = 0;
    for (final id in _selection.toList()) {
      if (!live()) return 0;
      try {
        final applied = await allowedAndApply(id, action);
        if (!live()) return 0;
        if (applied && _selection.remove(id)) done++;
      } catch (_) {
        try {
          if (!live()) return 0;
        } catch (_) {
          return 0;
        }
        rethrow;
      }
    }
    return live() ? done : 0;
  }
}
