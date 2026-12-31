// Only the compiled mobile entry may supply an in-process capability. The
// public policy, argv, URLs and platform messages cannot construct this host.
import 'dart:convert';
import 'dart:io' show Platform;

import 'package:flutter/widgets.dart' show WidgetsFlutterBinding;

import 'guarded_device.dart' show guardMobile;
import 'installed.dart';
import 'main.dart' as client;
import 'shell/lifecycle.dart' show platformCode;
import 'shell/policy.dart' show compareBuild;

bool _entered = false;

void launchInstalledMobile(Installation? Function() protectedSource) {
  if (_entered) throw StateError('already started');
  _entered = true;
  final views =
      WidgetsFlutterBinding.ensureInitialized().platformDispatcher.views;
  if (views.isEmpty) throw StateError('display unavailable');
  Installation? ready;
  try {
    final view = views.single;
    final size = view.physicalSize.shortestSide;
    final ratio = view.devicePixelRatio;
    if (size.isFinite && size > 0 && ratio.isFinite && ratio > 0) {
      final p = platformCode(size / ratio);
      if ((p == 'IP' && Platform.isIOS) || (p == 'AN' && Platform.isAndroid)) {
        final source = _installation(p, protectedSource);
        if (source != null) ready = guardMobile(source);
      }
    }
  } catch (_) {
    ready = null;
  }
  // No retry on a failed handoff: main consumes the pending grant exactly once.
  if (ready == null) {
    client.main();
    return;
  }
  client.startInstalled(ready);
}

bool _hostName(String name) {
  final labels = name.split('.');
  final label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  return name.length <= 253 &&
      labels.length > 1 &&
      RegExp(r'^[a-z]').hasMatch(labels.last) &&
      labels.every(label.hasMatch);
}

bool _catalog(CatalogReceipt r, Set<String> hosts) {
  final g = r.grant;
  final u = g.address;
  final none = g.maintenance == 'none';
  bool text(String s, bool required) =>
      s.isNotEmpty == required &&
      s.trim() == s &&
      utf8.encode(s).length <= 2048 &&
      !RegExp(r'[\p{Cc}\p{Cf}]', unicode: true).hasMatch(s);
  return compareBuild(g.latest, g.minimum) >= 0 &&
      g.mandatory == (compareBuild('0.5.0', g.minimum) < 0) &&
      g.update == (compareBuild('0.5.0', g.latest) < 0) &&
      const {
        'public',
        'invitation',
        'approval',
        'closed',
      }.contains(g.registration) &&
      const {'none', 'login', 'registration', 'all'}.contains(g.maintenance) &&
      (none ? g.until == null : g.until?.isUtc == true) &&
      text(g.notesVi, true) &&
      text(g.notesEn, true) &&
      text(g.messageVi, !none) &&
      text(g.messageEn, !none) &&
      u.scheme == 'https' &&
      u.port == 443 &&
      hosts.contains(u.host) &&
      u.authority == u.host &&
      !u.hasQuery &&
      !u.hasFragment &&
      utf8.encode(u.toString()).length <= 2048 &&
      !u.pathSegments.any(
        (s) =>
            s == '.' ||
            s == '..' ||
            RegExp(r'[%?#/\\\x00-\x1f\x7f]').hasMatch(s),
      );
}

Installation? _installation(
  String platform,
  Installation? Function() protectedSource,
) {
  const api = String.fromEnvironment('ULTRATEL_API');
  const releases = String.fromEnvironment('ULTRATEL_RELEASE_HOSTS');
  // A build-time restriction only, never evidence of authenticity.
  const env = String.fromEnvironment('ULTRATEL_ENVIRONMENT');
  final origin = Uri.parse(api);
  final names = releases.split(',');
  final hosts = names.toSet();
  if (!_hostName(origin.host) ||
      (api != 'https://${origin.host}' && api != 'https://${origin.host}/') ||
      !RegExp(r'^[A-Za-z0-9_-]{1,96}$').hasMatch(env) ||
      hosts.length != names.length ||
      !hosts.every(_hostName))
    return null;
  final source = protectedSource();
  if (source == null ||
      source.platform != platform ||
      source.environment != env ||
      source.origin.toString() != api)
    return null;
  Installation wrap(CatalogReceipt? Function() read) => Installation(
    platform: platform,
    environment: env,
    origin: origin,
    verified: read,
    bind: source.bind,
    deliver: source.deliver,
  );
  // Preserve a single monotonic fence across preflight and all subsequent reads.
  CatalogReceipt? transient;
  final fence = CatalogHost(
    wrap(() {
      final r = source.verified();
      if (r == null || !_catalog(r, hosts)) return null;
      transient = r;
      return r;
    }),
  );
  var reading = false;
  CatalogReceipt? verified() {
    if (reading) return null;
    reading = true;
    try {
      final grant = fence.currentGrant();
      return grant == null ? null : transient;
    } finally {
      transient = null;
      reading = false;
    }
  }

  return verified() == null ? null : wrap(verified);
}
