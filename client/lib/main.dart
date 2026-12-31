import 'package:flutter/widgets.dart';

import 'assembly.dart';
import 'installed.dart';
import 'shell/app.dart';
import 'shell/entry.dart';
import 'shell/lifecycle.dart';

// Only a compiled, in-process platform launcher can pass capabilities. No
// command-line, environment, platform channel, or JavaScript argument is a host.
Installation? _pending;
bool _started = false;

void startInstalled(Installation installation) {
  if (_started || _pending != null) throw StateError('already started');
  _pending = installation;
  main();
}

void main() {
  if (_started) throw StateError('already started');
  _started = true;
  final installation = _pending;
  _pending = null;
  final binding = WidgetsFlutterBinding.ensureInitialized();
  final view = binding.platformDispatcher.views.first;
  final platform = platformCode(
    view.physicalSize.shortestSide / view.devicePixelRatio,
  );
  if (installation != null && installation.platform == platform) {
    startTrustedClient(platform, CatalogHost(installation));
    return;
  }
  // Missing or mismatched installation: opaque failure UI, no network, no PIN.
  runApp(UltraTel(feature: feature));
}
