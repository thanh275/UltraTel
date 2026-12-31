import 'dart:async';

import '../access/controller.dart';
import '../alerts/controller.dart';
import '../contacts/controller.dart';
import '../inbox/controller.dart';
import '../messages/controller.dart';
import '../profile/controller.dart';
import '../retention/controller.dart';
import '../sync/cursor.dart';
import 'session.dart';

abstract interface class Surfaces {
  // Drop cached UI state including snippets, pins, files, badges and open quotes.
  void coverContent();
  // Treat the event only as an invalidation hint. Locally invalidate and
  // re-read authorized projections without trusting event data. Never open
  // rooms, download anything, send external notifications, query the OS
  // address book or mutate targets. Return false to block cursor advancement.
  Future<bool> refresh(Change event, int epoch);
  void renderPage(String room, HistoryPage page);
}

final class Coordinator {
  final ChatSession session;
  final Surfaces ui;
  final InboxController inbox;
  final MessageController messages;
  final CursorController history;
  final RetentionController retention;
  final ContactsController contacts;
  final AlertController alerts;
  final ProfileController profile;
  // Installed once by the owning M3 client, before the first sync.
  late final void Function()? Function(Set<String>) captureFiles;
  (String, int, int)? _room;
  int? _firstPage;
  late final int? Function(String) _cursorSerial;
  int _turn = 0;
  late final int Function() _inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial;
  Coordinator._(
    this.session,
    this.ui,
    Visibility rights,
    AudioPort audio,
    AddressBook book,
    void Function(String?, bool) warning,
  ) : inbox = InboxController(session),
      messages = MessageController(session, audio),
      history = CursorController(session, rights),
      retention = RetentionController(session, warning),
      contacts = ContactsController(session, book),
      alerts = AlertController(session),
      profile = ProfileController(session) {
    session.attach(_lock);
  }
  factory Coordinator(
    GuardPort guard,
    ChatTransport transport,
    Surfaces ui,
    Visibility rights,
    AudioPort audio,
    AddressBook book,
    void Function(String?, bool) warning,
  ) {
    final protected = SessionGuard(guard, transport);
    int Function()? readInbox, readPages, readSync, readOther, readPreview;
    int? Function(String)? readCursor;
    void bindInbox(int Function() read, int Function() preview) {
      readInbox ??= read;
      readPreview ??= preview;
    }
    void bindPages(int Function() read, int Function() sync, int Function() other,
        int? Function(String) cursor) {
      readCursor ??= cursor;
      readOther ??= other;
      readPages ??= read;
      readSync ??= sync;
    }
    final result = runZoned(
        () => Coordinator._(protected.chat, ui, rights, audio, book, warning),
        zoneValues: {InboxController: bindInbox, CursorController: bindPages});
    result._inboxSerial = readInbox!;
    result._pageSerial = readPages!;
    result._cursorSerial = readCursor!;
    result._syncSerial = readSync!;
    result._otherSerial = readOther!;
    result._previewSerial = readPreview!;
    return result;
  }
  AccessController get access => session.gate;
  void _lock() {
    ++_refresh;
    _firstPage = null;
    _room = null;
    ++_turn;
    ui.coverContent();
  }

  void invalidate() {
    ++_refresh;
    // No visible baseline survives invalidation. Require a fresh snapshot.
    history.clear();
    _cover();
  }

  void _cover() {
    _firstPage = null;
    ++_turn;
    inbox.clear();
    ui.coverContent();
  }

  int _refresh = 0, _navigation = 0, _peerBoundary = 0;
  final _receiptOwners = <int>{};
  Future<void> _deliverReceipts(int epoch, bool Function() retained) async {
    final source = session.transport;
    if (source is! DeviceReceipts || !_receiptOwners.add(epoch)) return;
    final sent = <String>{};
    final boundary = _peerBoundary;
    bool current() => epoch == session.epoch && boundary == _peerBoundary && retained();
    try {
      while (current() && sent.length < 100) {
        final accepted = await session.withSession<bool>((stamp) async {
          if (!current()) return false;
          final item = source.pendingReceipt(stamp);
          if (item == null || item.room.isEmpty || item.message.isEmpty ||
              item.revision < 1 || item.key.isEmpty || !sent.add(item.key) ||
              item.preview || item.read && !item.pairAllowed || !item.current() || !current()) return false;
          final ack = await messages.receipt(item.room, item.message, item.revision, item.key,
              read: item.read, preview: item.preview, pairAllowed: item.pairAllowed);
          return ack && current() && item.current() && current() && item.record();
        });
        if (accepted != true) return;
      }
    } catch (_) {
      // Never advance a device outbox on an ambiguous response.
    } finally {
      _receiptOwners.remove(epoch);
    }
  }

  static bool _groupAccessChange(String kind) =>
      kind == 'group.changed' || kind == 'group.policy' || kind == 'group.joined' ||
      kind == 'peer.restarted';

  Future<bool> start() => _start(null);

  Future<bool> _start(int? expectedGeneration) async {
    final source = session.gate.bindReadTurn();
    final before = _refresh, epoch = session.epoch, nav = _navigation;
    final loads = _LoadFence(_inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial);
    final int gen;
    try {
      if (!session.open || before != _refresh || epoch != session.epoch) return false;
      gen = history.rights.generation;
      if (expectedGeneration != null && expectedGeneration != gen) return false;
      if (before != _refresh || epoch != session.epoch) return false;
    } catch (_) {
      return false;
    }
    if (!source() || nav != _navigation || !loads.owns) return false;
    final token = ++_refresh;
    bool current() => source() && session.open && history.rights.generation == gen &&
        token == _refresh && epoch == session.epoch && source();
    bool ownsView() => token == _refresh && epoch == session.epoch &&
        nav == _navigation && loads.owns;
    bool retained() => ownsView() && current() && ownsView();
    try {
      if (!retained()) return false;
      bool Function()? pendingCover;
      void stageCover(bool Function() retire) { pendingCover = retire; }
      Future<bool> update(List<Change> changes, bool snapshot) async {
        final retire = pendingCover;
        pendingCover = null;
        // A valid revocation must still interrupt a different navigation.
        if (!current()) return false;
        return _onChanges(changes, snapshot, token, epoch, gen, nav, loads,
            retire: retire);
      }
      int? acceptedPages() => ownsView() ? loads.reopened : null;
      if (!ownsView() || !loads.expectSync()) return false;
      bool invalidateAccess(List<Change> changes, bool snapshot) {
        if (!current() || !loads.ownsSync) return false;
        bool changed(String kind) => changes.any((e) => e.kind == kind);
        final global = snapshot || changed('privacy.changed') || changed('policy.changed');
        final rooms = <String>{
          if (global || changes.any((e) => e.kind == 'reference.revoked' && e.room.isEmpty)) '',
          for (final e in changes)
            if (_groupAccessChange(e.kind) ||
                e.kind == 'conversation.cleared' || e.kind == 'message.removed' ||
                e.kind == 'message.changed' || e.kind == 'message.edited' ||
                e.kind == 'retention.changed') e.room,
        };
        final restarted = changed('peer.restarted');
        if (restarted) ++_peerBoundary;
        final checkFiles = captureFiles(rooms);
        alerts.invalidateWrites(targets: global || restarted || changed('target.changed'),
            preferences: global || restarted || changed('settings.changed'));
        try {
          if (global || restarted || changed('consent.changed')) contacts.invalidateConsent();
        } finally {
          // Device callbacks may already have replaced the open document.
          checkFiles?.call();
        }
        return current() && loads.ownsSync;
      }
      final done = await runZoned(() => history.applyDelta(update,
          invalidateAccess: invalidateAccess),
          zoneValues: {update: (gen, acceptedPages, stageCover)});
      if (done) {
        if (!retained()) return false;
        unawaited(alerts.reconcileTarget());
        if (retained()) unawaited(_deliverReceipts(epoch, source));
        return retained();
      }
    } catch (_) {
      // A failure and a negative result share the same cleanup owner.
    }
    try {
      if (retained()) invalidate();
    } catch (_) {
      // A reentrant cover may have started a new turn. Never clean twice.
    }
    return false;
  }

  Future<bool> expireVisible() async {
    final before = _refresh, epoch = session.epoch, nav = _navigation;
    final loads = _LoadFence(_inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial);
    final int gen;
    try {
      if (!session.open || before != _refresh || epoch != session.epoch) return false;
      gen = history.rights.generation;
      if (epoch != session.epoch || before != _refresh) return false;
    } catch (_) {
      return false;
    }
    if (nav != _navigation || !loads.owns) return false;
    final token = ++_refresh;
    try {
      final ok = await _onChanges(const [], false, token, epoch, gen, nav, loads,
          expiring: true);
      return ok && session.open && gen == history.rights.generation &&
          token == _refresh && epoch == session.epoch && nav == _navigation && loads.owns;
    } catch (_) {
      try {
        if (!session.open || gen != history.rights.generation ||
            epoch != session.epoch || token != _refresh || nav != _navigation || !loads.owns) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<bool> refreshAfterRemoval(bool accepted) async {
    final before = _refresh, epoch = session.epoch, nav = _navigation, turn = _turn;
    final loads = _LoadFence(_inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial);
    if (!accepted) return false;
    final int gen;
    try {
      gen = history.rights.generation;
      if (!session.open || gen != history.rights.generation ||
          before != _refresh || epoch != session.epoch || nav != _navigation ||
          turn != _turn || !loads.expectSync()) return false;
    } catch (_) {
      return false;
    }
    final token = ++_refresh;
    // As before, removal resets the cursor. A fresh snapshot clears the
    // selection; this is not a request to reopen a previously selected room.
    history.clear();
    if (!loads.expectCover()) return false;
    bool covered() => session.open && gen == history.rights.generation &&
        epoch == session.epoch && token == _refresh && nav == _navigation &&
        _turn == turn + 1 && loads.owns;
    try {
      _cover();
      if (!covered()) return false;
    } catch (_) {
      try {
        if (!covered()) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
    return _start(gen);
  }

  Future<bool> _onChanges(List<Change> changes, bool snapshot,
      int token, int epoch, int gen, int nav, _LoadFence loads,
      {bool Function()? retire, bool expiring = false}) async {
    final source = session.gate.bindReadTurn();
    bool owner() => source() && session.open && history.rights.generation == gen &&
        session.epoch == epoch && token == _refresh && source();
    if (!owner() || !loads.ownsSync) return false;
    if (changes.any((e) => e.kind == 'device.revoked' ||
        e.kind == 'generation.changed')) {
      access.interrupt(Signal.revoke);
      return false;
    }
    if (nav != _navigation || !loads.owns) return false;
    // Retire a rendered page only as its owner commits to covering it.
    // No UI or permission callback runs between these local mutations.
    if (expiring) {
      if (!loads.expectSync()) return false;
      history.purge();
    } else if (retire == null || !retire()) {
      return false;
    }
    if (!loads.expectCover()) return false;
    // Expiry may refresh a rendered room, never a cancelled selection.
    if (snapshot || (expiring && _firstPage == null) ||
        _room?.$2 != epoch || _room?.$3 != gen ||
        changes.any(
          (e) =>
              e.kind == 'privacy.changed' ||
              e.kind == 'policy.changed' ||
              e.kind == 'conversation.cleared' ||
              _groupAccessChange(e.kind) && e.room == _room?.$1,
        ))
      _room = null;
    final n = _turn + 1;
    _cover();
    bool live() => owner() && n == _turn && nav == _navigation && loads.owns;
    bool ownsInbox() => source() && token == _refresh && epoch == session.epoch &&
        n == _turn && nav == _navigation && loads.owns;
    if (!live() || !loads.expectInbox() ||
        !await _scoped(inbox, gen, ownsInbox, () => inbox.loadInbox()) ||
        !live()) return false;
    const refreshKinds = <String>{
      'message.created', 'message.changed', 'message.edited', 'message.removed',
      'draft.changed', 'notice.created', 'read.changed', 'retention.changed',
      'conversation.cleared', 'consent.changed', 'contact.changed',
      'contact.joined', 'profile.changed', 'settings.changed', 'target.changed',
    };
    for (final e in changes) {
      if (refreshKinds.contains(e.kind)) {
        if (!live() || !await ui.refresh(e, epoch) || !live()) return false;
      }
    }
    final selection = _room;
    if (selection == null || selection.$2 != epoch || selection.$3 != gen) return live();
    final selected = selection.$1;
    // A room can be past the first inbox page. Recheck through its own gate.
    if (changes.any(
      (e) => e.room == selected && e.kind == 'conversation.cleared',
    )) {
      _room = null;
      return live();
    }
    if (!live()) return false;
    final opened = await _openRoom(selected, false, token, loads, gen);
    return opened && owner() && nav == _navigation && loads.owns;
  }

  Future<bool> openRoom(String room, {bool older = false}) =>
      _openRoom(room, older, null);

  Future<bool> _openRoom(String room, bool older, int? refresh,
      [_LoadFence? inherited, int? expectedGeneration]) async {
    final before = _turn, epoch = session.epoch;
    final owner = refresh ?? _refresh;
    final loads = inherited ??
        _LoadFence(_inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial);
    final pageTurn = _pageSerial() + 1;
    final issuedCursor = _firstPage;
    bool retainsCursor() => !older || issuedCursor != null &&
        issuedCursor == _firstPage && issuedCursor == _cursorSerial(room);
    bool retained() => owner == _refresh && retainsCursor() && loads.owns;
    final int gen;
    try {
      if (room.isEmpty || older && (_room?.$1 != room || !retainsCursor()) ||
          !session.open ||
          epoch != session.epoch || before != _turn) return false;
      gen = history.rights.generation;
      if (older && _room != (room, epoch, gen)) return false;
      if (expectedGeneration != null && expectedGeneration != gen) return false;
      if (before != _turn || epoch != session.epoch ||
          !retained()) return false;
    } catch (_) {
      return false;
    }
    if (refresh == null) ++_navigation;
    final n = ++_turn;
    bool live() => session.open && history.rights.generation == gen &&
        retained() &&
        session.epoch == epoch && _turn == n && _room == (room, epoch, gen);
    bool Function()? stillIssued;
    try {
      if (!older) {
        if (!session.open || gen != history.rights.generation ||
            epoch != session.epoch || n != _turn ||
            !retained()) return false;
        if (!loads.expectPreview()) return false;
        _firstPage = null;
        _room = (room, epoch, gen);
        inbox.closePreview();
        if (!retained() || epoch != session.epoch || n != _turn) return false;
        ui.coverContent();
      }
      if (!live()) return false;
      bool ownsPage() => n == _turn && epoch == session.epoch && _room == (room, epoch, gen) &&
          retained();
      if (!retained() || !loads.expectPage() || pageTurn != _pageSerial() + 1) return false;
      void Function()? commit;
      final page = await _scoped(history, gen, ownsPage,
          () => history.openPage(room, older: older),
          defer: (accept) { commit ??= accept; });
      if (page == null) return false;
      bool issued() {
        try {
          // Checking items does not acknowledge rendering.
          page.items;
          return page.generation == gen && ownsPage();
        } catch (_) {
          return false;
        }
      }
      stillIssued = issued;
      if (!live() || page.generation != gen) return false;
      final rights = history.rights;
      List<Document>? readItems() {
        try {
          return page.items;
        } on StateError {
          return null;
        }
      }
      final items = readItems();
      if (items == null) return false;
      for (final d in items) {
        if (d.room != room || d.revision < 1 || !live() ||
            !rights.visible(d) || !live()) return false;
        for (final field in d.fields.keys) {
          if (!rights.fieldAllowed(d, field) || !live()) return false;
        }
      }
      final now = rights.trustedNow();
      if (!live() || items.any((d) =>
          d.expires != null && (now == null || !now.isBefore(d.expires!)) ||
          d.kind != 'removed' && now == null)) return false;
      if (!identical(items, readItems())) return false;
      // Reading next stages the cursor; only this caller may commit it.
      final HistoryPage accepted;
      try {
        accepted = HistoryPage(gen, page.next, page.more, items);
      } on StateError {
        return false;
      }
      final apply = commit;
      if (apply == null || !ownsPage()) return false;
      ui.renderPage(room, accepted);
      if (!live() || !issued() || !ownsPage()) return false;
      try {
        apply();
      } on StateError {
        return false;
      }
      _firstPage = pageTurn;
      return true;
    } catch (_) {
      try {
        if (!live() || !(stillIssued?.call() ?? true)) return false;
      } catch (_) {
        return false;
      }
      rethrow;
    }
  }

  Future<bool> dispatch(
    String request,
    String room,
    String kind,
    String envelope,
    int version, {
    String? object,
    int? draftVersion,
    SendSlot? slot,
    String? quote,
    int? quoteVersion,
    String? excerpt,
  }) async {
    final epoch = session.epoch, nav = _navigation;
    final refresh = _refresh, turn = _turn;
    final loads = _LoadFence(_inboxSerial, _pageSerial, _syncSerial, _otherSerial, _previewSerial);
    final selection = _room;
    bool mayRefresh() => nav == _navigation && selection == _room &&
        refresh == _refresh && turn == _turn && loads.owns;
    if (selection == null || selection.$1 != room || selection.$2 != epoch) return false;
    bool current() {
      bool retained() => epoch == session.epoch;
      try {
        return retained() && session.open && retained() &&
            history.rights.generation == selection.$3 && retained();
      } catch (_) {
        return false;
      }
    }
    if (!current() || !mayRefresh()) return false;
    bool stillSelected() => epoch == session.epoch && mayRefresh();
    final ack = await _scoped(messages, selection.$3, stillSelected, () =>
        messages.send(
          request,
          room,
          kind,
          envelope,
          version,
          objectRef: object,
          draftVersion: draftVersion,
          slot: slot,
          quoteId: quote,
          quoteVersion: quoteVersion,
          excerpt: excerpt,
        ));
    if (!ack || !current()) return false;
    // A refresh failure is not a rejected send. Status stays accepted until sync.
    try {
      // A cancelled refresh does not change the transport acknowledgement.
      if (mayRefresh()) await _start(selection.$3);
    } catch (_) {
      // _start owns invalidation. Never clear a new refresh here.
    }
    return current();
  }
  // The direct recipient consumes one cancellation check. It never grants access.
  Future<T> _scoped<T>(Object key, int expected, bool Function() owns,
      Future<T> Function() read, {void Function(void Function())? defer}) {
    bool Function(int)? pending = (actual) => actual == expected && owns();
    bool Function(int)? take() {
      final current = pending;
      pending = null;
      return current;
    }
    return runZoned(read, zoneValues: {key: take, if (defer != null) take: defer});
  }
}

// Read-only serials. Never take over the value observed after a callback.
final class _LoadFence {
  final int Function() inbox, pages, sync, other, preview;
  final int first, projection;
  int expected, synchronization, peek, reopened = 0;
  _LoadFence(this.inbox, this.pages, this.sync, this.other, this.preview)
      : expected = inbox(), first = pages(), projection = other(),
        peek = preview(), synchronization = sync();
  bool get ownsSync => synchronization == sync();
  bool get owns => ownsSync && projection == other() && peek == preview() && expected == inbox() &&
      first + reopened == pages();
  bool expectSync() {
    if (!owns) return false;
    ++synchronization;
    return true;
  }
  bool expectCover() {
    if (!owns) return false;
    ++expected;
    ++peek;
    return true;
  }
  bool expectPreview() {
    if (!owns) return false;
    ++peek;
    return true;
  }
  bool expectInbox() {
    if (!owns) return false;
    ++expected;
    return true;
  }
  bool expectPage() {
    if (!owns) return false;
    ++reopened;
    return true;
  }
}
