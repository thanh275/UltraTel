import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../chat/m4.dart';
import '../access/controller.dart';
import '../profile/controller.dart';
import 'native.dart' if (dart.library.js_interop) 'web.dart' as host;
import 'lifecycle.dart';
import 'brand.dart';
import 'labels.dart';
import 'ports.dart';
import 'policy.dart';
import 'auth.dart';
import 'home.dart';

typedef FeatureBuilder = Widget Function(
  String,
  bool,
  String,
  M4Client?,
  bool,
  void Function(String, String),
  VoidCallback,
);

abstract interface class Artwork {
  String get screen;
  String get language;
  String get theme;
  List<RowView> chats(bool vi);
  List<LineView> messages(String id, bool vi);
}

// A stale attachment must not tear down a newer client's resources.
abstract interface class SessionPorts implements PrivatePorts {
  bool acceptsPolicy(String platform, PublicPolicy policy);
  void refreshPolicy(Boot value, PublicPolicy policy);
  void releaseLate(Boot value);
}

class UltraTel extends StatefulWidget {
  final PrivatePorts? ports;
  final Artwork? plates;
  final FeatureBuilder feature;
  const UltraTel({super.key, required this.feature, this.ports, this.plates})
    : assert(ports == null || plates == null);
  @override
  State<UltraTel> createState() => _UltraState();
}

enum Phase {
  loading,
  failed,
  update,
  maintenance,
  login,
  pin,
  chat,
  blank,
  curtain,
}

bool _sameBoot(Boot? a, Boot? b) {
  if (a == null || b == null) return a == null && b == null;
  return identical(a.client, b.client) &&
      identical(a.identity, b.identity) &&
      identical(a.devices, b.devices) &&
      a.hasDevice == b.hasDevice;
}

final class _CursorRefresh {
  final bool Function() stillOwns;
  bool running = false;
  bool pending = false;
  bool Function()? expiry;
  _CursorRefresh(this.stillOwns);
}

class _UltraState extends State<UltraTel> with WidgetsBindingObserver {
  _CursorRefresh? _cursorRefresh;
  late final Lifecycle life;
  Phase phase = Phase.loading;
  PublicPolicy? policy;
  Boot? boot;
  Timeline? view;
  Timer? watch;
  int attempt = 0, tree = 0;
  bool closing = false, boundSession = false;
  bool _ringShown = false;
  String language = 'system', theme = 'system', wallpaper = 'bay';
  FontChoice scale = FontChoice.system;
  String? cap;
  bool fade = false;
  PrivatePorts? get ports => widget.ports;
  bool get art => widget.plates != null;
  final homeKey = GlobalKey<HomeState>();
  @override
  void initState() {
    super.initState();
    final metrics = WidgetsBinding.instance.platformDispatcher.views.first;
    life = Lifecycle(
      platformCode(
        metrics.physicalSize.shortestSide / metrics.devicePixelRatio,
      ),
    );
    WidgetsBinding.instance.addObserver(this);
    if (!life.web) host.bind(event);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      if (life.web && !art) host.bind(event);
      unawaited(host.invoke<bool>('ready'));
      if (art) {
        final p = widget.plates!;
        language = p.language;
        theme = p.theme;
        phase = switch (p.screen) {
          'S01' => Phase.loading,
          'S02' || 'S03' => Phase.login,
          'S04' => Phase.pin,
          'S05' => Phase.blank,
          _ => Phase.chat,
        };
        paint();
      } else if (!life.covered) {
        start();
      }
      watch = Timer.periodic(const Duration(seconds: 1), (_) {
        if (!mounted || art) return;
        if (life.expired && !life.needsGate) {
          event('tick', null);
          return;
        }
        if ((phase == Phase.login || phase == Phase.pin) &&
            !authCurrent(attempt)) {
          if (!life.covered && !life.exited) event('lock', null);
          return;
        }
        if (phase == Phase.chat && !readable) {
          event(ports?.online == false ? 'offline' : 'lock', null);
          return;
        }
        if (_checkExpiry()) return;
        final b = boot, n = attempt;
        if (phase == Phase.pin ||
            phase == Phase.chat &&
                (_ringShown ||
                    b != null &&
                        (_ringAllowed(b, n, Phase.chat) &&
                                b.client.calls.pendingRing != null ||
                            b.client.calls.current != null)))
          paint();
      });
    });
  }

  bool allowed(PublicPolicy? p) {
    final api = ports;
    if (api is! SessionPorts || p == null) return false;
    try {
      return api.acceptsPolicy(life.platform, p);
    } catch (_) {
      return false;
    }
  }

  // An existing device may accept its protected offline PIN path. This is
  // never sufficient to show a conversation, renew a session or resume login.
  bool get offlinePin =>
      phase == Phase.pin &&
      !life.online &&
      ports?.online == false &&
      (boundSession || boot?.hasDevice == true) &&
      policy?.mandatory == false &&
      policy?.stopAll == false;

  bool authCurrent(int n) =>
      current(n) &&
      (phase == Phase.login || phase == Phase.pin) &&
      (art || offlinePin || allowed(policy));

  bool get readable =>
      !life.covered &&
      !life.exited &&
      !life.expired &&
      (art ||
          allowed(policy) &&
              boot?.client.base.chat.access.canRead == true &&
              ports?.leaseValid == true &&
              ports?.online == true);
  void paint() {
    if (!mounted || closing) return;
    setState(() {});
    if (life.web && !life.covered && !life.exited && phase != Phase.curtain) {
      final n = attempt;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (current(n) &&
            phase != Phase.curtain &&
            (phase != Phase.chat || readable))
          host.veil(false);
      });
    }
  }

  void warn(String? s, bool invisible) {
    cap = s;
    fade = invisible;
    paint();
  }

  void settings(Appearance a) {
    theme = a.theme;
    language = a.language;
    wallpaper = a.wallpaper;
    scale = a.size;
    paint();
  }

  bool current(int n) =>
      mounted && n == attempt && !life.covered && !life.exited;
  bool _samePolicy(PublicPolicy a, PublicPolicy b) =>
      a.revision == b.revision &&
      a.minimum == b.minimum &&
      a.latest == b.latest &&
      a.registration == b.registration &&
      a.maintenance == b.maintenance &&
      a.mandatory == b.mandatory &&
      a.update == b.update &&
      a.until?.toUtc() == b.until?.toUtc() &&
      a.download.toString() == b.download.toString() &&
      a.notes['vi'] == b.notes['vi'] &&
      a.notes['en'] == b.notes['en'] &&
      a.message['vi'] == b.message['vi'] &&
      a.message['en'] == b.message['en'];

  _CursorRefresh? _captureRefresh(Boot b, int n, Timeline surface, SessionPorts api) {
    bool attached() =>
        mounted &&
        !closing &&
        !art &&
        current(n) &&
        phase == Phase.chat &&
        identical(view, surface) &&
        identical(ports, api) &&
        _sameBoot(boot, b);
    if (!attached()) return null;
    final session = b.client.base.chat.session;
    final epoch = session.epoch;
    bool sameSession() => attached() && session.epoch == epoch;
    if (!sameSession()) return null;
    final turn = session.gate.bindReadTurn();
    bool stillOwns() => sameSession() && turn() && sameSession();
    if (!stillOwns() || !readable || !stillOwns()) return null;
    return _CursorRefresh(stillOwns);
  }

  bool _checkExpiry() {
    if (closing || art || phase != Phase.chat || !current(attempt)) return false;
    final surface = view;
    if (surface == null) return false;
    final deadline = surface.deadline;
    if (deadline == null) return false;
    final stamp = surface.pageStamp, room = surface.room;
    final b = boot, n = attempt, api = ports;
    if (room == null || b == null || api is! SessionPorts) return false;
    try {
      final refresh = _captureRefresh(b, n, surface, api);
      if (refresh == null) return true;
      bool samePage() =>
          refresh.stillOwns() &&
          surface.pageStamp == stamp &&
          surface.room == room;
      if (!samePage()) return true;
      final DateTime? now;
      try {
        if (!readable || !samePage()) return true;
        now = b.client.base.chat.history.rights.trustedNow();
      } catch (_) {
        if (samePage()) event('lock', null);
        return true;
      }
      if (!samePage()) return true;
      if (now == null) {
        event('lock', null);
        return true;
      }
      if (!readable || !samePage()) return true;
      if (now.isBefore(deadline)) return false;
      surface.coverContent();
      bool covered() =>
          refresh.stillOwns() &&
          identical(view, surface) &&
          surface.pageStamp == stamp + 1 &&
          surface.room == null;
      if (covered()) _queueRefresh(b, refresh, expiry: covered);
    } catch (_) {
      // A failed ownership check cannot authorize a refresh.
    }
    return true;
  }

  void _queueRefresh(
    Boot b,
    _CursorRefresh refresh, {
    bool Function()? expiry,
  }) {
    bool valid() => refresh.stillOwns() && (expiry == null || expiry());
    if (!valid() || !readable || !valid()) return;
    final active = _cursorRefresh;
    if (active != null && active.stillOwns()) {
      if (!identical(_cursorRefresh, active) || !valid()) return;
      if (expiry != null) {
        active.expiry = expiry;
      } else if (active.running || active.expiry != null) {
        active.pending = true;
      }
      return;
    }
    if (!identical(_cursorRefresh, active) || !valid()) return;
    refresh.pending = expiry == null;
    refresh.expiry = expiry;
    _cursorRefresh = refresh;
    bool owns() => identical(_cursorRefresh, refresh) && refresh.stillOwns();
    scheduleMicrotask(() async {
      try {
        while (owns() && (refresh.expiry != null || refresh.pending)) {
          final guard = refresh.expiry;
          if (guard != null) {
            refresh.expiry = null;
          } else {
            refresh.pending = false;
          }
          refresh.running = true;
          try {
            if (guard != null && !guard()) continue;
            if (!owns() || !readable || !owns()) continue;
            if (guard != null) {
              if (!guard() || !owns()) continue;
              await b.client.base.chat.expireVisible();
            } else {
              await b.client.base.chat.start();
            }
          } catch (_) {
            // Consume only this operation and drain any pending request.
          } finally {
            if (identical(_cursorRefresh, refresh)) refresh.running = false;
          }
        }
      } finally {
        if (identical(_cursorRefresh, refresh)) _cursorRefresh = null;
      }
    });
  }

  Future<void> start({bool defer = false}) async {
    final n = ++attempt;
    phase = Phase.loading;
    paint();
    try {
      // Invalidate in-flight reads and old identity callbacks before fetching.
      if (boot != null) ports!.cancelReads();
      if (!current(n)) return;
      // Never contact the configured API from an unprovisioned runner.
      if (ports is! SessionPorts || life.noBus) throw StateError('runtime');
      final previous = policy;
      final p = await PublicPolicy.fetch(
        life.platform,
        previous?.revision ?? 0,
        build: '0.5.0',
      );
      if (!current(n)) return;
      final accepted = allowed(p);
      if (!current(n)) return;
      if (!accepted) throw StateError('policy');
      final unchanged = previous != null && _samePolicy(previous, p);
      if (previous?.revision == p.revision && !unchanged) {
        throw StateError('policy');
      }
      final deferred = defer &&
          previous != null &&
          previous.update &&
          !previous.mandatory &&
          unchanged;
      policy = p;
      if (p.mandatory || p.update && !deferred) {
        phase = Phase.update;
        return;
      }
      if (p.stopAll) {
        phase = Phase.maintenance;
        return;
      }
      final api = ports;
      if (api is! SessionPorts || life.noBus) throw StateError('runtime');
      if (boot == null) {
        final surface = Timeline(api, paint);
        var expired = false;
        final value = await api
            .attach(life.platform, p, surface, warn, (s) {
              if (s == 'hostClosed') {
                _isolate();
              } else if (s == 'refresh') {
                final captured = attempt, b = boot;
                _CursorRefresh? refresh;
                try {
                  if (b != null) {
                    refresh = _captureRefresh(b, captured, surface, api);
                  }
                } catch (_) {
                  // Preserve the repaint even when a guard fails.
                }
                event(s, null);
                if (b != null && refresh != null) {
                  try {
                    _queueRefresh(b, refresh);
                  } catch (_) {
                    // A failed authority check cannot authorize a read.
                  }
                }
              } else {
                event(s, null);
              }
            })
            .then<Boot>((value) {
              if (expired) {
                api.releaseLate(value);
                throw StateError('late');
              }
              return value;
            })
            .timeout(
              const Duration(seconds: 12),
              onTimeout: () {
                expired = true;
                throw TimeoutException('attach');
              },
            );
        if (!current(n) || !allowed(p) || !current(n)) {
          api.releaseLate(value);
          if (current(n)) phase = Phase.failed;
          return;
        }
        boot = value;
        view = surface;
      } else {
        api.refreshPolicy(boot!, p);
      }
      final b = boot!;
      await b.identity.bootstrap().timeout(const Duration(seconds: 8));
      if (!current(n)) return;
      final stillAllowed = allowed(p);
      if (!current(n)) return;
      if (!stillAllowed) {
        disconnect();
        throw StateError('policy');
      }
      if (b.hasDevice ||
          boundSession ||
          b.client.base.chat.access.gate == Gate.blank) {
        await resume(n);
      } else {
        phase = Phase.login;
        life.needsGate = false;
        life.reset();
      }
    } catch (_) {
      if (current(n)) {
        failAttempt(n);
      }
    } finally {
      if (current(n)) paint();
    }
  }

  Future<void> resume(int n) async {
    final b = boot!, api = ports!;
    await api.renewControl().timeout(const Duration(seconds: 8));
    if (!current(n)) return;
    if (!allowed(policy)) {
      disconnect();
      throw StateError('policy');
    }
    await b.client.foreground(online: api.online);
    if (!current(n)) return;
    life.needsGate = false;
    life.reset();
    await gate(n);
  }

  // Invalidate the entire attempt before cleanup can trigger a callback. A
  // timeout never implies that an operation was rolled back on the server.
  void failAttempt(int n) {
    if (!current(n) || closing || art) return;
    ++attempt;
    ++tree;
    life.needsGate = true;
    phase = Phase.failed;
    cap = null;
    ClipboardStatusCache.hasImage = false;
    final prior = boot;
    final surface = view;
    final fence = attempt;
    try {
      try {
        prior?.devices.cancel();
        surface?.coverContent();
      } finally {
        try {
          if (fence == attempt && _sameBoot(boot, prior)) ports?.cancelReads();
        } finally {
          if (fence == attempt && _sameBoot(boot, prior))
            prior?.client.security(Signal.background);
        }
      }
    } catch (_) {
      // Cleanup may fail in a host adapter. The previous binding is not reusable.
      if (fence == attempt && _sameBoot(boot, prior)) {
        try {
          disconnect();
        } catch (_) {
          /* Keep the opaque failure page. */
        }
      }
    } finally {
      if (fence == attempt) paint();
    }
  }

  Future<void> gate(int n) async {
    if (!current(n)) return;
    try {
      await enterGate(n);
    } catch (_) {
      failAttempt(n);
    }
  }

  Future<void> enterGate(int n) async {
    if (!current(n)) return;
    if (offlinePin) {
      final state = boot?.client.base.chat.access.gate;
      if (state == Gate.blank) {
        phase = Phase.blank;
      } else if (state == Gate.revoked) {
        disconnect();
        phase = Phase.failed;
      } else if (state != Gate.pin &&
          state != Gate.timed &&
          state != Gate.remote) {
        phase = Phase.failed;
      }
      paint();
      return;
    }
    if (!allowed(policy)) {
      phase = Phase.failed;
      disconnect();
      paint();
      return;
    }
    final b = boot!, c = b.client.base.chat;
    if (c.access.gate == Gate.pin && phase == Phase.login) boundSession = true;
    switch (c.access.gate) {
      case Gate.opened:
        boundSession = true;
        if (!readable) {
          failAttempt(n);
          return;
        }
        final pref = await ports!.preferences().timeout(
          const Duration(seconds: 8),
        );
        if (!current(n)) return;
        if (!readable) {
          event('lock', null);
          return;
        }
        settings(pref.appearance);
        life.applyIdle(pref.idleMinutes);
        if (!await c.start().timeout(const Duration(seconds: 12))) {
          failAttempt(n);
          return;
        }
        if (current(n)) {
          if (!readable) {
            event('lock', null);
            return;
          }
          phase = Phase.chat;
          life.reset();
        }
      case Gate.blank:
        phase = Phase.blank;
      case Gate.revoked:
        disconnect();
        phase = Phase.failed;
      default:
        phase = Phase.pin;
    }
    paint();
  }

  void disconnect() {
    _ringShown = false;
    boundSession = false;
    life.applyIdle(Lifecycle.defaultMinutes);
    final old = boot;
    boot = null;
    final surface = view;
    view = null;
    try {
      surface?.coverContent();
    } finally {
      try {
        old?.client.dispose();
      } finally {
        ports?.detach();
      }
    }
  }

  int? nativeTicket;
  void acknowledgeFrame(int ticket) {
    if (life.web) return;
    nativeTicket = ticket;
    final binding = WidgetsBinding.instance;
    binding.addPostFrameCallback((_) {
      if (!mounted ||
          closing ||
          life.exited ||
          life.covered ||
          nativeTicket != ticket)
        return;
      if (phase == Phase.chat && !art && !readable) {
        event('lock', null);
        acknowledgeFrame(ticket);
        return;
      }
      nativeTicket = null;
      unawaited(host.invoke<bool>('ready', ticket));
    });
    binding.scheduleFrame();
  }

  bool _isolating = false;

  // A terminal host loss is not an ordinary lock and cannot reuse Boot.
  // Invalidate the UI first. Adapter failures must not skip later cleanup.
  void _isolate() {
    if (_isolating || !mounted || closing || art) return;
    _isolating = true;
    ++attempt;
    ++tree;
    life.needsGate = true;
    phase = Phase.failed;
    cap = null;
    ClipboardStatusCache.hasImage = false;
    try {
      try {
        host.veil(true);
      } finally {
        try {
          boot?.devices.cancel();
        } finally {
          try {
            ports?.cancelReads();
          } finally {
            disconnect();
          }
        }
      }
    } catch (_) {
      // disconnect clears both references before delegating to the adapters.
      // Never report a successful logout or reconnect from this failure path.
    } finally {
      _isolating = false;
      paint();
    }
  }

  void event(String name, Object? payload) {
    if (!mounted || closing || life.exited || _isolating) return;
    try {
      _dispatch(name, payload);
    } catch (_) {
      _isolate();
      if (name == 'quit') unawaited(host.invoke<bool>('quit'));
    }
  }

  void _dispatch(String name, Object? payload) {
    final before = attempt;
    if (name == 'visible' && payload is int) acknowledgeFrame(payload);
    if ({'hidden', 'minimized', 'screenLock', 'closed', 'quit'}.contains(name))
      nativeTicket = null;
    if (name == 'drop' || name == 'pasteImage') {
      if (phase == Phase.chat && readable && payload != null)
        homeKey.currentState?.attach(name, payload);
      return;
    }
    if (name == 'pasteReady') {
      ClipboardStatusCache.hasImage = payload == true;
      return;
    }
    if (name == 'refresh') {
      paint();
      return;
    }
    if (name == 'revoked' ||
        name == 'remote' ||
        name == 'policy' ||
        name == 'changed') {
      boot?.client.security(
        name == 'revoked'
            ? Signal.revoke
            : name == 'remote'
            ? Signal.lock
            : Signal.credentialsChanged,
      );
      if (attempt != before) return;
      name = 'otherLock';
    }
    final prev = phase;
    if (name == 'obscured' ||
        name == 'closed' ||
        name == 'offline' ||
        name == 'otherLock' ||
        name == 'otherLogout')
      host.veil(true);
    final e = life.handleLifecycle(name, boot?.client);
    if (attempt != before || e == Effect.nothing) return;
    final n = ++attempt;
    ++tree;
    cap = null;
    ClipboardStatusCache.hasImage = false;
    phase = Phase.curtain;
    FocusManager.instance.primaryFocus?.unfocus();
    paint();
    ports?.cancelReads();
    if (attempt != n) return;
    view?.coverContent();
    if (attempt != n) return;
    boot?.devices.cancel();
    if (attempt != n) return;
    if (name == 'logout' || name == 'otherLogout' || e == Effect.exit) {
      disconnect();
    }
    if (e == Effect.exit) {
      if (name == 'quit') unawaited(host.invoke<bool>('quit'));
      return;
    }
    if (attempt != n || life.covered) return;
    if (art) {
      phase = Phase.pin;
      paint();
      return;
    }
    // Returning offline may offer the bound device's PIN but cannot open chat.
    if (name == 'offline' || (life.web && name == 'visible' && !life.online)) {
      final c = boot?.client;
      if (c != null &&
          !life.noBus &&
          ports?.online == false &&
          (boundSession || boot?.hasDevice == true) &&
          policy?.stopAll == false &&
          policy?.mandatory == false &&
          prev != Phase.login) {
        c.base.chat.access.foreground(online: false);
        if (!current(n)) return;
        phase = Phase.pin;
        unawaited(gate(n));
        return;
      } else {
        phase = Phase.failed;
      }
      paint();
      return;
    }
    start();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (life.web) return;
    switch (state) {
      case AppLifecycleState.detached:
      case AppLifecycleState.hidden:
      case AppLifecycleState.paused:
        event('hidden', null);
      case AppLifecycleState.inactive:
        break; // OS shield covers a transient system sheet without locking chat.
      case AppLifecycleState.resumed:
        event('visible', null);
    }
  }

  @override
  void dispose() {
    closing = true;
    ++attempt;
    try {
      watch?.cancel();
      WidgetsBinding.instance.removeObserver(this);
    } finally {
      try {
        host.detach();
      } finally {
        try {
          disconnect();
        } finally {
          super.dispose();
        }
      }
    }
  }

  void activity() {
    if (life.expired && !art) {
      event('tick', null);
    } else {
      life.touch();
    }
  }

  @override
  Widget build(BuildContext context) {
    final loc = language == 'system'
        ? WidgetsBinding.instance.platformDispatcher.locale.languageCode
        : language;
    final t = Copy(loc == 'vi');
    return MaterialApp(
      key: ValueKey(tree),
      debugShowCheckedModeBanner: false,
      title: 'UltraTel',
      theme: bay(false),
      darkTheme: bay(true),
      highContrastTheme: bay(false, highContrast: true),
      highContrastDarkTheme: bay(true, highContrast: true),
      themeMode: theme == 'system'
          ? ThemeMode.system
          : theme == 'dark'
          ? ThemeMode.dark
          : ThemeMode.light,
      themeAnimationDuration: Duration.zero,
      locale: Locale(t.vi ? 'vi' : 'en'),
      supportedLocales: const [Locale('vi'), Locale('en')],
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      builder: (context, child) {
        final mq = MediaQuery.of(context);
        final factor = [.9, 1.0, 1.15, 1.32, 1.0][scale.index];
        return MediaQuery(
          data: mq.copyWith(
            textScaler: scale == FontChoice.system
                ? mq.textScaler
                : TextScaler.linear(mq.textScaler.scale(16) * factor / 16),
          ),
          child: Focus(
            canRequestFocus: false,
            onKeyEvent: (_, e) {
              if (e is KeyDownEvent) activity();
              return KeyEventResult.ignored;
            },
            child: Listener(
              onPointerDown: (_) => activity(),
              onPointerSignal: (_) => activity(),
              child: child,
            ),
          ),
        );
      },
      home: Builder(
        builder: (context) {
          final c = Theme.of(context).colorScheme;
          final body = life.covered || life.exited || phase == Phase.curtain
              ? const SizedBox.expand()
              : page(context, t);
          return Scaffold(
            backgroundColor: c.surface,
            body: SafeArea(
              child: LayoutBuilder(builder: (context, constraints) => Column(
                children: [
                  if (art && !life.covered)
                    ColoredBox(
                      color: c.secondaryContainer,
                      child: SizedBox(
                        width: double.infinity,
                        child: Text(
                          t.sample,
                          textAlign: TextAlign.center,
                          style: Theme.of(context).textTheme.labelMedium,
                        ),
                      ),
                    ),
                  ConstrainedBox(
                    constraints: BoxConstraints(maxHeight: constraints.maxHeight * .4),
                    child: SingleChildScrollView(child: _incomingCard(t)),
                  ),
                  Expanded(child: body),
                  if (cap != null && phase == Phase.chat && readable)
                    AnimatedOpacity(
                      opacity: fade ? 0 : 1,
                      duration: Duration(
                        milliseconds: MediaQuery.disableAnimationsOf(context)
                            ? 0
                            : 240,
                      ),
                      onEnd: () {
                        if (fade) {
                          cap = null;
                          paint();
                        }
                      },
                      child: Text(cap!, style: TextStyle(color: c.error)),
                    ),
                ],
              )),
            ),
          );
        },
      ),
    );
  }

  bool _ringAllowed(Boot b, int n, Phase surface) {
    bool owns() => !art && !closing && current(n) &&
        identical(boot?.client, b.client) &&
        identical(boot?.identity, b.identity) &&
        identical(boot?.devices, b.devices) &&
        boot?.hasDevice == b.hasDevice && phase == surface && life.online;
    try {
      return owns() &&
          (surface == Phase.pin || surface == Phase.chat) &&
          allowed(policy) &&
          ports?.online == true &&
          (surface == Phase.pin
              ? !offlinePin && authCurrent(n) &&
                  b.client.base.chat.access.gate == Gate.pin
              : readable) &&
          owns();
    } catch (_) {
      return false;
    }
  }

  Widget _incomingCard(Copy t) {
    _ringShown = false;
    final b = boot, n = attempt, surface = phase;
    if (b == null || !_ringAllowed(b, n, surface))
      return const SizedBox.shrink();
    final calls = b.client.calls;
    final ring = calls.pendingRing;
    if (ring == null || !_ringAllowed(b, n, surface))
      return const SizedBox.shrink();
    _ringShown = true;
    bool fresh() => _ringAllowed(b, n, surface) &&
        identical(calls.pendingRing, ring) && _ringAllowed(b, n, surface);
    Future<void> decline() async {
      try {
        if (!fresh()) return;
        await calls.decline(ring.id);
      } catch (_) {
        // Refresh from the controller even if delivery failed after silence.
      } finally {
        if (_ringAllowed(b, n, surface)) paint();
      }
    }

    void open() {
      try {
        if (surface != Phase.chat || !fresh()) return;
        homeKey.currentState?.go(ring.group ? 'S17' : 'S16', ring.id);
      } catch (_) {
        if (_ringAllowed(b, n, surface)) paint();
      }
    }

    return Semantics(
      container: true,
      liveRegion: true,
      child: Card(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(ring.caller, maxLines: 1, overflow: TextOverflow.ellipsis),
              Text(ring.mode == 'video'
                  ? t('Cuộc gọi video đến', 'Incoming video call')
                  : t('Cuộc gọi thoại đến', 'Incoming voice call')),
              if (surface == Phase.pin)
                Text(t('Nhập mã PIN để nghe máy', 'Enter your PIN to answer')),
              Wrap(
                alignment: WrapAlignment.end,
                spacing: 8,
                children: [
                  TextButton(
                    onPressed: decline,
                    child: Text(t('Từ chối', 'Decline')),
                  ),
                  if (surface == Phase.chat)
                    FilledButton(
                      onPressed: open,
                      child: Text(t('Mở cuộc gọi', 'Open call')),
                    ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget page(BuildContext context, Copy t) {
    final p = policy, n = attempt;
    switch (phase) {
      case Phase.login:
      case Phase.pin:
        return AuthPanel(
          key: ValueKey((phase, n)),
          t: t,
          pin: phase == Phase.pin,
          policy: p,
          api: ports,
          boot: boot,
          platform: life.platform,
          scene: widget.plates?.screen,
          reload: () {
            if (authCurrent(n)) start();
          },
          failed: () => failAttempt(n),
          fresh: () => authCurrent(n),
          onGate: () => gate(n),
        );
      case Phase.chat:
        if (!readable) return const SizedBox.shrink();
        return Home(
          key: homeKey,
          t: t,
          boot: boot,
          ports: ports,
          view: view,
          feature: widget.feature,
          life: life,
          art: widget.plates,
          wallpaper: wallpaper,
          settings: settings,
          event: event,
          readable: () => readable && current(n),
        );
      case Phase.blank:
        return Column(
          children: [
            ListTile(title: Text(t.tabs[2])),
            const Spacer(),
            const Emblem(),
            Text(t('Chưa có cuộc trò chuyện', 'No chats yet')),
            const Spacer(),
            IconButton(
              onPressed: () => event('lock', null),
              tooltip: t.lock,
              icon: const Icon(Icons.lock_outline),
            ),
          ],
        );
      case Phase.loading:
        return Center(
          child: TweenAnimationBuilder<double>(
            tween: Tween(begin: .88, end: 1),
            duration: Duration(
              milliseconds: MediaQuery.disableAnimationsOf(context) ? 0 : 320,
            ),
            builder: (_, v, child) => Transform.scale(scale: v, child: child),
            child: const Emblem(size: 78),
          ),
        );
      default:
        final upgrade = phase == Phase.update,
            down = phase == Phase.maintenance,
            lang = t.vi ? 'vi' : 'en';
        return Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 400),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Emblem(),
                  const SizedBox(height: 24),
                  Text(
                    upgrade
                        ? (p!.mandatory
                              ? t('Cần cập nhật', 'Update required')
                              : t('Có phiên bản mới', 'New version available'))
                        : down
                        ? t('Đang bảo trì', 'Under maintenance')
                        : t('Chưa sẵn sàng', 'Not available'),
                    style: Theme.of(context).textTheme.headlineSmall,
                  ),
                  const SizedBox(height: 12),
                  Text(
                    upgrade
                        ? p!.notes[lang]!
                        : down
                        ? p!.message[lang]!
                        : life.online
                        ? t.unavailable
                        : t.offline,
                    textAlign: TextAlign.center,
                  ),
                  if (down && p?.until != null)
                    Text('${t('Dự kiến đến', 'Until')} ${p!.until!.toLocal()}'),
                  const SizedBox(height: 20),
                  if (upgrade) ...[
                    // This URL is public, constrained to an approved host, and contains no query.
                    SelectableText(
                      p!.download.toString(),
                      textAlign: TextAlign.center,
                    ),
                    const SizedBox(height: 12),
                    FilledButton(
                      onPressed: () async {
                        if (!current(n)) return;
                        try {
                          if (!allowed(p)) throw StateError('policy');
                          if (ports != null) {
                            if (await ports!.deliverRelease(p.download)) return;
                          } else {
                            await Clipboard.setData(
                              ClipboardData(text: p.download.toString()),
                            );
                            if (context.mounted && current(n))
                              ScaffoldMessenger.of(context).showSnackBar(
                                SnackBar(
                                  content: Text(
                                    t(
                                      'Đã sao chép liên kết cập nhật.',
                                      'Update link copied.',
                                    ),
                                  ),
                                ),
                              );
                            return;
                          }
                        } catch (_) {
                          /* preserve the policy gate and the visible address */
                        }
                        if (context.mounted && current(n))
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(
                              content: Text(
                                t(
                                  'Không mở được liên kết. Hãy sao chép địa chỉ ở trên.',
                                  'Cannot open the link. Copy the address above.',
                                ),
                              ),
                            ),
                          );
                      },
                      child: Text(
                        ports == null
                            ? t(
                                'Sao chép liên kết cập nhật',
                                'Copy update link',
                              )
                            : t.update,
                      ),
                    ),
                    if (!p.mandatory)
                      TextButton(
                        onPressed: () => start(defer: true),
                        child: Text(t('Để sau', 'Later')),
                      ),
                  ],
                  TextButton(onPressed: () => start(), child: Text(t.retry)),
                ],
              ),
            ),
          ),
        );
    }
  }
}
