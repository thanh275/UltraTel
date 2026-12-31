import 'package:flutter/widgets.dart';

import 'chat_installation.dart';
import 'installed.dart';
import 'main.dart' as client;
import 'shell/lifecycle.dart' show platformCode;

/// Compiled, protected adapter. Independently authenticate the catalog and
/// trusted clock, durably commit the revision floor and read it back afresh.
abstract interface class WorkspaceSource {
  String get platform;
  String get environment;
  Uri get origin;
  CatalogReceipt? verifyAndCommit();
  CatalogReceipt? readBack();

  /// Recheck current authorization at commit, authenticate control events and
  /// own failed acquisition cleanup. Retire devices and call ended on close.
  ChatDevices acquire(
    CatalogReceipt receipt,
    void Function(ControlEvent) control,
    void Function() ended,
  );

  /// Synchronously release only this attempt, preserving prior leases.
  void discard(ChatDevices devices);

  /// Revalidate authorization and the exact URL at commit. Never redirect.
  Future<bool> handoffExact(CatalogReceipt receipt, String url);
}

bool _sameRelease(CatalogReceipt a, CatalogReceipt b) =>
    a.grant == b.grant &&
    a.grant.address.toString() == b.grant.address.toString() &&
    a.origin == b.origin &&
    a.origin.toString() == b.origin.toString() &&
    a.environment == b.environment &&
    a.committedRevision == b.committedRevision &&
    a.notBefore == b.notBefore &&
    a.expires == b.expires;

Installation? _prepare(WorkspaceSource source) {
  final binding = WidgetsFlutterBinding.ensureInitialized();
  final view = binding.platformDispatcher.views.single;
  final shortest = view.physicalSize.shortestSide;
  final ratio = view.devicePixelRatio;
  if (!shortest.isFinite || shortest <= 0 || !ratio.isFinite || ratio <= 0) {
    return null;
  }
  final logical = shortest / ratio;
  if (!logical.isFinite || logical <= 0) return null;
  final platform = platformCode(logical);
  if (!const {'PA', 'TA', 'MC', 'WN', 'WB'}.contains(platform) ||
      source.platform != platform) {
    return null;
  }
  final environment = source.environment;
  final origin = source.origin;
  if (environment.isEmpty) return null;

  var floor = 0;
  DateTime? lastUtc;
  var reading = false;
  var interrupted = false;

  bool valid(CatalogReceipt r) {
    final now = r.trustedNow;
    final previous = lastUtc;
    if (r.committedRevision > floor) floor = r.committedRevision;
    if (!now.isUtc || (previous != null && now.isBefore(previous))) {
      return false;
    }
    lastUtc = now;
    return r.grant.platform == platform &&
        r.environment == environment &&
        r.origin == origin &&
        r.origin.toString() == origin.toString() &&
        r.grant.revision > 0 &&
        r.grant.revision <= 9007199254740991 &&
        r.grant.revision == r.committedRevision &&
        r.committedRevision == floor &&
        r.notBefore.isUtc &&
        r.expires.isUtc &&
        !now.isBefore(r.notBefore) &&
        now.isBefore(r.expires);
  }

  CatalogReceipt? read([CatalogReceipt? expected]) {
    if (reading) {
      interrupted = true;
      return null;
    }
    reading = true;
    interrupted = false;
    try {
      final committed = source.verifyAndCommit();
      if (committed == null || !valid(committed) || interrupted) return null;
      final current = source.readBack();
      if (current == null ||
          !valid(current) ||
          !_sameRelease(committed, current) ||
          source.platform != platform ||
          source.environment != environment ||
          source.origin != origin ||
          source.origin.toString() != origin.toString()) {
        return null;
      }
      if (expected != null &&
          (!_sameRelease(expected, current) ||
              !expected.trustedNow.isUtc ||
              committed.trustedNow.isBefore(expected.trustedNow))) {
        return null;
      }
      return interrupted ? null : current;
    } catch (_) {
      return null;
    } finally {
      reading = false;
    }
  }

  if (read() == null) return null;
  return chatInstallation(
    platform: platform,
    environment: environment,
    origin: origin,
    verified: () => read(),
    acquire: (receipt, control, ended) {
      final current = read(receipt);
      if (current == null) throw StateError('No current workspace grant');
      return source.acquire(current, control, ended);
    },
    discard: source.discard,
    deliver: (receipt) async {
      try {
        final current = read(receipt);
        if (current == null || !current.grant.update) return false;
        final url = current.grant.address.toString();
        if (!await source.handoffExact(current, url)) return false;
        return read(current) != null;
      } catch (_) {
        return false;
      }
    },
  );
}

void startWorkspaceChat(WorkspaceSource? source) {
  Installation? installation;
  try {
    if (source != null) installation = _prepare(source);
  } catch (_) {
    installation = null;
  }
  if (installation == null) {
    client.main();
    return;
  }
  client.startInstalled(installation);
}
