import '../calls/controller.dart';

// @K2c
final class Tile {
  final String id;
  final bool highlighted, large;
  const Tile(this.id, this.highlighted, this.large);
}

final class Panel {
  final List<Tile> items;
  final int columns, page, pages;
  const Panel(this.items, this.columns, this.page, this.pages);
}

// @K2a K2b K2c K2d
final class RoomsController {
  final CallsController calls;
  String? pinned;
  bool speaker = false;
  final Map<String, (CallState, bool Function())> _offers = {};
  final Map<String, Object> _discoveries = {};
  (CallState, bool Function())? _micPrompt;
  Object _lifetime = Object();
  RoomsController(this.calls) {
    calls.session.attach(clear);
  }
  void clear() {
    _lifetime = Object();
    pinned = null;
    speaker = false;
    _discoveries.clear();
    _offers.clear();
    _micPrompt = null;
  }

  // @K2a K2b
  Future<bool> discover(String id) async {
    final session = calls.session;
    final epoch = session.epoch, retained = session.gate.bindReadTurn();
    if (id.isEmpty || id.runes.length > 192 || !retained()) return false;
    final request = Object();
    _discoveries[id] = request;
    bool owns() => identical(_discoveries[id], request) &&
        epoch == session.epoch && retained();
    try {
      if (!session.open || !owns()) return false;
      final x = await session.withSession<CallState>((stamp) {
        if (!stamp.valid || !owns()) throw StateError('stale offer');
        return session.transport.request<CallState>(stamp, 'getCall',
            Map<String, Object>.unmodifiable({'call': id}), null);
      });
      if (!owns() || !session.open || !owns()) return false;
      final previous = _offers[id];
      if (x == null || !x.group || x.call != id || x.room.isEmpty ||
          x.room.runes.length > 192 || x.seat < 0 || x.revision < 1 ||
          !const {'audio', 'video'}.contains(x.mode) ||
          !const {'ringing', 'connecting', 'active', 'reconnecting', 'ended'}.contains(x.phase)) {
        _offers.remove(id);
        return false;
      }
      if (previous != null && previous.$2() &&
          (previous.$1.room != x.room || previous.$1.revision > x.revision)) return false;
      if (x.phase == 'ended' || x.seat != 0) {
        _offers.remove(id);
        return x.phase != 'ended';
      }
      _offers[id] = (x, retained);
      return true;
    } catch (_) {
      if (!owns()) return false;
      rethrow;
    } finally {
      if (identical(_discoveries[id], request)) _discoveries.remove(id);
    }
  }

  CallState? offer(String id) {
    final offer = _offers[id];
    return offer != null && offer.$2() && calls.session.open &&
        offer.$2() && identical(_offers[id]?.$1, offer.$1) ? offer.$1 : null;
  }
  void forget(String id) {
    _discoveries.remove(id);
    _offers.remove(id);
    if (_micPrompt?.$1.call == id) _micPrompt = null;
  }

  bool Function() _bindLive(CallState x) {
    final session = calls.session, epoch = session.epoch;
    final lifetime = _lifetime;
    final retained = session.gate.bindReadTurn();
    bool current() {
      final live = calls.current;
      return identical(lifetime, _lifetime) && epoch == session.epoch &&
          live != null && identical(live, x) && live.group &&
          live.call.isNotEmpty && live.call.runes.length <= 192 &&
          live.room.isNotEmpty && live.room.runes.length <= 192 &&
          live.seat > 0 && live.revision > 0 &&
          const {'audio', 'video'}.contains(live.mode) &&
          const {'connecting', 'active', 'reconnecting'}.contains(live.phase);
    }
    return () => current() && retained() && session.open && retained() && current();
  }

  void requestMic(String id) {
    final x = calls.current;
    if (x == null || x.call != id) return;
    final valid = _bindLive(x);
    if (valid()) _micPrompt = (x, valid);
  }

  bool get requested {
    final prompt = _micPrompt;
    if (prompt == null) return false;
    final valid = prompt.$2();
    if (!identical(_micPrompt?.$2, prompt.$2)) return false;
    if (!valid) _micPrompt = null;
    return valid;
  }

  Future<bool> replyMic(bool userAccepted) async {
    final prompt = _micPrompt;
    if (prompt == null) return false;
    _micPrompt = null;
    if (!userAccepted || !prompt.$2()) return false;
    return calls.microphone(true);
  }

  // @K2a K2b K2c K2d
  void dispose() {
    calls.session.detach(clear);
    clear();
  }

  Future<bool> open(String room, String mode, List<String> invite) {
    _micPrompt = null;
    return calls.enter('openCallRoom', {
      'room': room,
      'mode': mode,
      'invite': List<String>.unmodifiable(invite),
    });
  }
  Future<bool> join(String call, int revision, {bool replace = false}) {
    _micPrompt = null;
    return calls.enter('joinCallRoom', {
      'call': call,
      'revision': revision,
    }, replace: replace);
  }
  Future<bool> _apply(String op, Map<String, Object> body) async {
    final session = calls.session, epoch = session.epoch;
    final retained = session.gate.bindReadTurn();
    final x = calls.current;
    if (x == null || !x.group || x.seat < 1 || !retained()) return false;
    bool sameLeg() {
      final live = calls.current;
      return live != null && live.call == x.call && live.room == x.room &&
          live.group && live.seat == x.seat && epoch == session.epoch && retained();
    }
    final id = calls.port.nextOperation();
    if (id.isEmpty || id.runes.length > 192 || !sameLeg() ||
        !identical(x, calls.current) || !retained()) return false;
    final fields = Map<String, Object>.unmodifiable({...x.ref, ...body});
    final CallState? out;
    try {
      out = await session.withSession<CallState>((stamp) {
        if (!stamp.valid || !identical(x, calls.current) || !retained() ||
            epoch != session.epoch) throw StateError('stale room');
        return session.transport.request<CallState>(stamp, op, fields, id);
      });
    } catch (_) {
      if (!sameLeg() || !identical(x, calls.current) || !retained()) return false;
      rethrow;
    }
    if (out == null || !sameLeg() || out.call != x.call || out.room != x.room ||
        !out.group || out.revision < x.revision ||
        (out.seat != x.seat && !(out.phase == 'ended' && out.seat == 0)) ||
        !const {'audio', 'video'}.contains(out.mode)) return false;
    final live = calls.current;
    if (live == null || !retained() || live.call != x.call || live.room != x.room ||
        live.seat != x.seat || live.revision > out.revision) return false;
    if (out.phase == 'ended' && _micPrompt?.$1.call == out.call) {
      _micPrompt = null;
    }
    final ok = calls.acceptState(out);
    return ok || out.phase == 'ended' && retained() && epoch == session.epoch &&
        session.open && calls.current == null && retained();
  }

  Future<bool> invite(List<String> ids) =>
      _apply('inviteCallRoom', {'invite': List<String>.unmodifiable(ids)});
  // @K2b K2c H4c
  Future<bool> manage(String action, {String? target}) async {
    if (!const {'mute', 'requestMic', 'remove', 'end'}.contains(action) ||
        (action == 'end') != (target == null))
      return false;
    return _apply('manageCallRoom', {
      'action': action,
      if (target != null) 'target': target,
    });
  }

  // @K2d K1g K1c H4c
  Future<bool> changeMode(String mode) =>
      _apply('changeRoomMode', {'mode': mode});
  Future<bool> expand(String room, List<String> selected) =>
      calls.expand(room, selected);
  // @K2c
  Panel roster(String? speaking, int page, {required bool landscape}) => tiles(
    calls.current?.participants.map((p) => p.id).toList() ?? [],
    speaking,
    page,
    landscape: landscape,
  );
  void pin(String? id) {
    if (calls.current?.group == true) pinned = pinned == id ? null : id;
  }

  Panel tiles(
    List<String> people,
    String? speaking,
    int page, {
    required bool landscape,
  }) {
    if (calls.current?.group != true || people.isEmpty)
      return const Panel([], 1, 0, 0);
    final ids = people.toSet().toList();
    if (!ids.contains(pinned)) pinned = null;
    final focus =
        pinned ?? (speaker && ids.contains(speaking) ? speaking : null);
    if (focus != null) ids.remove(focus);
    final size = focus != null ? (landscape ? 5 : 3) : 6;
    final pages = ids.isEmpty ? 1 : (ids.length + size - 1) ~/ size;
    final index = page.clamp(0, pages - 1).toInt();
    final items = [
      if (focus != null) Tile(focus, focus == speaking, true),
      for (final id in ids.skip(index * size).take(size))
        Tile(id, id == speaking, false),
    ];
    return Panel(List.unmodifiable(items), landscape ? 3 : 2, index, pages);
  }

  Future<List<String>> subscribe(Panel panel) async {
    final x = calls.current;
    if (x == null || x.mode != 'video') return const [];
    final session = calls.session;
    final valid = _bindLive(x);
    try {
      if (!valid()) return const [];
      final participants = {for (final p in x.participants) p.id};
      if (!valid()) return const [];
      final ids = <String>{};
      for (final tile in panel.items) {
        final id = tile.id;
        if (!valid() || id.isEmpty || id.runes.length > 192 ||
            !participants.contains(id) || !ids.add(id)) return const [];
      }
      if (ids.isEmpty || !valid()) return const [];
      final visible = List<String>.unmodifiable(ids);
      final fields = Map<String, Object>.unmodifiable({
        ...x.ref,
        'visible': visible,
      });
      if (!valid()) return const [];
      final operation = calls.port.nextOperation();
      if (!valid() || operation.isEmpty || operation.runes.length > 192) {
        return const [];
      }
      String? self;
      final result = await session.withSession<List<String>>((stamp) {
        if (!stamp.valid || !valid()) throw StateError('stale room');
        self = stamp.account;
        if (self == null || self!.isEmpty || !stamp.valid || !valid()) {
          throw StateError('stale room');
        }
        return session.transport.request<List<String>>(
            stamp, 'roomTracks', fields, operation);
      });
      if (result == null || self == null || !valid()) return const [];
      final tracks = <String>{};
      for (final id in result) {
        if (!valid()) return const [];
        if (id != self && ids.contains(id)) tracks.add(id);
      }
      if (!valid()) return const [];
      final cameras = {for (final p in x.participants) if (p.camera) p.id};
      if (!valid()) return const [];
      final output = List<String>.unmodifiable(tracks.where(cameras.contains));
      return valid() ? output : const [];
    } catch (_) {
      if (!valid()) return const [];
      rethrow;
    }
  }
}
