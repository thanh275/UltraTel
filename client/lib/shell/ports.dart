import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';

import '../chat/m4.dart';
import '../chat/coordinator.dart';
import '../sync/cursor.dart';
import '../identity/controller.dart' as a;
import '../devices/controller.dart';
import '../profile/controller.dart';
import '../alerts/controller.dart';
import 'policy.dart';

// Only projections released by the current session. No token, raw PIN or key here.
typedef RowView = ({
  String id,
  String title,
  String kind,
  String subtitle,
  // Already authorized by inbox Row.Activity, Online, Last and MemberCount.
  String activity,
  bool? online,
  DateTime? lastSeen,
  int memberCount,
  String state,
  DateTime? time,
  int badge,
  int revision,
  // Supplied by authorized inbox.Row.PolicyRevision.
  int policyRevision,
  bool muted,
  bool pinned,
  bool canCall,
  bool canWrite,
  bool canPin,
  bool canTime,
});
typedef LineView = ({
  String id,
  String body,
  String kind,
  String sender,
  String state,
  String? origin,
  String? excerpt,
  int revision,
  bool mine,
  bool pinned,
  bool removed,
  bool edited,
  bool editable,
  // Supplied by the viewer-filtered group server View.CanRemoveForAll.
  bool canRemoveForAll,
  // The projection supplies an immutable, viewer-authorized emoji count
  // summary without names or IDs. Permitted identities come from details.
  Map<String, int> reactionCounts,
  DateTime? sent,
});
typedef Data = Map<String, Object>;
typedef Options = ({
  Appearance appearance,
  String name,
  String bio,
  String username,
  int profileVersion,
  int privacyVersion,
  int alertVersion,
  Set<AlertKind> kinds,
  Set<String> tones,
  String tone,
  String ring,
  bool vibrate,
  bool badge,
  bool sound,
  bool mentions,
  bool replies,
  bool contacts,
  // Native supplies the live authenticated consent revision for this stamp.
  int consentVersion,
  bool asked,
  bool restarted,
  int idleMinutes,
});
typedef Boot = ({
  M4Client client,
  a.IdentityController identity,
  DeviceController devices,
  bool hasDevice,
});

abstract interface class PrivatePorts {
  // Integration point for the verified runtime. No plaintext fallback.
  Future<Boot> attach(
    String platform,
    PublicPolicy policy,
    Surfaces view,
    void Function(String?, bool) retention,
    void Function(String) control,
  );
  Future<void> renewControl();
  bool get leaseValid;
  bool get online;
  void cancelReads();
  void detach();
  Future<bool> deliverRelease(Uri url);
  String operation();
  Future<String> bindInput(a.Stage step, List<String> fields);
  Future<void> bindLogin(a.Step step);
  Future<String> bindPair(Uint8List first, Uint8List second);
  String? get boundNumber;
  Widget? qrView({required bool account});
  bool get supportsDeviceWake;
  Future<bool> chooseDeviceWake(bool allow);
  Future<({String challenge, String binding, String display})?> scanLogin();
  Future<bool> changeAccount(a.Purpose purpose);
  Future<bool> logout();
  Future<Options> preferences();
  Future<bool> setIdle(int minutes);
  // The provider must recheck pending consent and operation at protected commit.
  Future<bool> syncContacts(bool enabled, {int? settingsRevision});
  Future<({String audience, Set<String> allow, Set<String> deny})> privacy(
    String field,
  );
  Future<List<({String id, String name})>> blocked();
  Future<bool> setBlock(String id, bool block);
  Future<bool> refresh(Change event, int epoch);
  RowView? room(String id);
  LineView? project(Document doc);
  String? snippet(Hit match);
  String? peek(String ref);
  Future<({String ref, String? excerpt})> seal(
    String room,
    String body, {
    String? quote,
    String? excerpt,
  });
  Future<String> sealDraft(String room, String body);
  Future<({String body, int revision})> draft(String room);
  Future<bool> locate(String room, String id);
  Future<bool> applySelection(
    String source,
    Map<String, int> messages,
    String action, {
    String? dest,
    bool showAuthor = false,
    bool both = false,
  });
  Future<List<String>> details(String room, String message);
  Future<bool> attachItem(String room, String kind, Object? value);
  Future<bool> microphone();
}

// Never retain a projected message across invalidation. Recheck visibility at render time.
final class Timeline implements Surfaces {
  final PrivatePorts ports;
  final void Function() invalidate;
  Timeline(this.ports, this.invalidate);
  final Map<String, Document> _items = {};
  String? room;
  bool older = false;
  int version = 0;
  DateTime? _deadline;
  int _pageStamp = 0;
  DateTime? get deadline => _deadline;
  int get pageStamp => _pageStamp;
  List<LineView> forRoom(String id) {
    if (id != room || !ports.leaseValid) return const [];
    return [
      for (final d in _items.values)
        if (ports.project(d) case final v?) v,
    ];
  }

  @override
  void coverContent() {
    _items.clear();
    room = null;
    older = false;
    _deadline = null;
    ++_pageStamp;
    ++version;
    invalidate();
  }

  @override
  Future<bool> refresh(Change event, int epoch) async {
    if (!ports.leaseValid) return false;
    final ok = await ports.refresh(event, epoch);
    if (ok && ports.leaseValid) {
      invalidate();
      return true;
    }
    return false;
  }

  @override
  void renderPage(String room, HistoryPage page) {
    if (!ports.leaseValid) return;
    if (this.room != room) _items.clear();
    this.room = room;
    older = page.more;
    final merged = {
      for (final d in page.items)
        if (d.room == room) d.id: d,
      ..._items,
    };
    for (final doc in page.items) {
      if (doc.room == room && doc.revision >= merged[doc.id]!.revision)
        merged[doc.id] = doc;
    }
    _items
      ..clear()
      ..addAll(merged);
    DateTime? earliest;
    for (final doc in _items.values) {
      final expires = doc.expires;
      if (expires != null && (earliest == null || expires.isBefore(earliest))) {
        earliest = expires;
      }
    }
    _deadline = earliest;
    ++_pageStamp;
    invalidate();
  }
}
