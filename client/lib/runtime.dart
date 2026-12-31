// U2-V05-01. Production composition only. No compile-time secrets or demo path.
import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:flutter/widgets.dart'
    show Widget, WidgetsFlutterBinding, runApp;

import 'access/controller.dart';
import 'alerts/mobile_wake.dart' show WakeChoice;
import 'identity/controller.dart' as a;
import 'devices/controller.dart';
import 'chat/coordinator.dart';
import 'chat/m4.dart';
import 'chat/private_transfers.dart' show PrivateTransfers;
import 'chat/session.dart';
import 'contacts/controller.dart';
import 'messages/controller.dart' show AudioPort, SendRefusal;
import 'media/controller.dart';
import 'media/viewer.dart';
import 'calls/media.dart';
import 'restart/controller.dart';
import 'sync/cursor.dart';
import 'shell/app.dart';
import 'shell/entry.dart';
import 'shell/policy.dart';
import 'shell/ports.dart';
import 'features/feature_scope.dart'
    show FeatureAccess, FeatureSources, FeatureResolver;
import 'features/pane.dart' show DirectoryPort, FeatureIssue;
import 'features/feature_host.dart' show bindFeature;

part 'features/session_access.dart';

typedef PrivacyValue = ({String audience, Set<String> allow, Set<String> deny});
typedef Scan = ({String challenge, String binding, String display});
typedef Sealed = ({String ref, String? excerpt});

// These are not assertions from UI. Live devices need an independently
// provisioned binding backed by the protected store and authenticated control.
typedef ControlBlock = ({int revision, Gate next, Duration? delay});

abstract interface class DeviceBinding
    implements GuardPort, a.AuthPort, DevicesPort {
  bool get online;
  bool get currentLease;
  bool get hasDevice;
  String? get boundNumber;
  // A non-null block must be authenticated and bound to the same device.
  Future<ControlBlock?> renew();
  Future<String> bind(a.Stage step, List<String> fields);
  Future<void> bindLogin(a.Step step);
  Future<String> storePair(Uint8List first, Uint8List second);
  Widget? loginQr();
  void invalidateInput();
  void close();
}

// This boundary receives the current Stamp, not merely an account name. Native
// adapters recheck it at commit and purge pending data synchronously on cancel.
abstract interface class PrivateData implements ChatTransport, Visibility {
  Future<Options> options(Stamp stamp);
  Future<bool> idle(Stamp stamp, int minutes, String op);
  Future<bool> contacts(Stamp stamp, bool enabled, String op);
  Future<PrivacyValue> privacy(Stamp stamp, String field);
  Future<List<({String id, String name})>> blocks(Stamp stamp);
  Future<bool> block(Stamp stamp, String id, bool enabled, String op);
  Future<bool> update(Stamp stamp, Change event, int epoch);
  RowView? row(String id);
  LineView? line(Document doc);
  Document? document(String room, String id);
  String? preview(String ref);
  Future<Sealed> encrypt(
    Stamp stamp,
    String room,
    String body,
    String? quote,
    String? excerpt,
  );
  /// Returns an opaque encrypted reference bound to this stamp's account and
  /// generation, this room and the exact purpose `draft_text` only.
  /// The reference must contain no quote, keys, media or plaintext.
  Future<String> encryptDraft(Stamp stamp, String room, String body);
  Future<({String body, int revision})> draft(Stamp stamp, String room);
  Future<bool> locate(Stamp stamp, String room, String id);
  Future<bool> batch(
    Stamp stamp,
    String room,
    Map<String, int> revisions,
    String action,
    String? dest,
    bool author,
    bool both,
    String op,
  );
  Future<List<String>> details(Stamp stamp, String room, String id);
  Future<bool> attach(
    Stamp stamp,
    String room,
    String kind,
    Object? value,
    String op,
  );
  Future<bool> microphone(Stamp stamp);
  Widget? accountQr();
  Future<Scan?> scan(Stamp stamp);
  Future<bool> change(Stamp stamp, a.Purpose purpose, String op);
  Future<bool> revoke(Stamp stamp, String op);
}

typedef Components = ({
  DeviceBinding device,
  PrivateData data,
  RestartVault vault,
  RestartTransport restart,
  AudioPort audio,
  AddressBook book,
  MediaPort media,
  MemoryViewer viewer,
  CallPort calls,
});

abstract interface class Provisioned {
  // Synchronous ownership transfer; prepare dependencies before calling runApp.
  // onControl must receive authenticated events, never raw push payloads.
  Components connect(
    String platform,
    PublicPolicy policy,
    void Function(String) onControl,
  );
  bool acceptsPolicy(String platform, PublicPolicy policy);
  bool approvedDownload(Uri url);
  Future<bool> openDownload(Uri url);
}

void runProvisioned(Provisioned source) {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(UltraTel(feature: feature, ports: BoundPorts(source)));
}

// Login may restart after a curtain without a device. Only a fresh, current
// policy can restart input; the login window itself never grants chat access.
final class _IdentityPort implements a.AuthPort {
  final BoundPorts owner;
  final int instance;
  final DeviceBinding device;
  _IdentityPort(this.owner, this.instance, this.device);
  void _check() {
    if (owner._instance != instance || !owner.online || !owner._approvedNow)
      owner._stale();
  }

  @override
  Future<a.Bootstrap> policy() async {
    _check();
    final ticket = owner._epoch, attempt = ++owner._policyAttempt;
    owner._inputReady = false;
    final policy = await device.policy();
    _check();
    if (ticket != owner._epoch ||
        attempt != owner._policyAttempt ||
        policy.requiredUpgrade ||
        policy.stopAll)
      owner._stale();
    final public = owner._approved!;
    owner._inputReady = true;
    // Neither source may relax a restriction imposed by the other.
    return a.Bootstrap(
      policy.requiredUpgrade || public.mandatory,
      policy.stopAll || public.stopAll,
      policy.stopLogin || public.stopLogin,
      policy.stopRegistration || public.stopSignup,
    );
  }

  Future<T> _invoke<T>(Future<T> Function(DeviceBinding) task) {
    _check();
    return owner._login(task);
  }

  @override
  Future<a.Step> begin(a.Purpose purpose, String destinationRef) =>
      _invoke((d) => d.begin(purpose, destinationRef));
  @override
  Future<a.Step> advance(a.Step current, String ref) =>
      _invoke((d) => d.advance(current, ref));
  @override
  Future<void> resend(a.Step current, String? ref) =>
      _invoke((d) => d.resend(current, ref));
  @override
  Future<void> cancel(String flow) async {
    // Cleanup remains possible after a policy expires, but not across devices.
    if (owner._instance != instance || !owner.online) owner._stale();
    await device.cancel(flow);
  }

  @override
  Future<void> decide(
    Stamp actor,
    String challenge,
    String binding,
    bool accept,
  ) async {
    _check();
    if (!owner._open ||
        !device.mayRead(actor) ||
        !{'IP', 'AN'}.contains(owner._platform))
      owner._stale();
    await device.decide(actor, challenge, binding, accept);
  }
}

final class BoundPorts implements SessionPorts {
  @override
  bool acceptsPolicy(String platform, PublicPolicy policy) =>
      source.acceptsPolicy(platform, policy);
  @override
  void releaseLate(Boot value) {
    final mine = identical(_boot?.client, value.client);
    try {
      value.client.dispose();
    } finally {
      if (mine && identical(_boot?.client, value.client)) detach();
    }
  }

  final Provisioned source;
  BoundPorts(this.source);
  Components? _parts;
  static bool _sameParts(Components? a, Components? b) {
    if (a == null || b == null) return a == null && b == null;
    return identical(a.device, b.device) &&
        identical(a.data, b.data) &&
        identical(a.vault, b.vault) &&
        identical(a.restart, b.restart) &&
        identical(a.audio, b.audio) &&
        identical(a.book, b.book) &&
        identical(a.media, b.media) &&
        identical(a.viewer, b.viewer) &&
        identical(a.calls, b.calls);
  }

  // Capture the lifetime of one acquisition, even during synchronous cleanup.
  bool Function()? _ended;
  Boot? _boot;
  int _instance = 0, _epoch = 0, _renewal = 0;
  bool _suspended = true, _inputReady = false;
  int _policyAttempt = 0;
  PublicPolicy? _approved;
  bool get _approvedNow {
    final target = _platform, p = _approved;
    if (target == null || p == null || p.mandatory || p.stopAll) return false;
    try {
      return source.acceptsPolicy(target, p);
    } catch (_) {
      return false;
    }
  }

  @override
  void refreshPolicy(Boot value, PublicPolicy policy) {
    final target = _platform;
    if (!_suspended ||
        _inputReady ||
        target == null ||
        !identical(_boot?.client, value.client) ||
        policy.mandatory ||
        policy.stopAll ||
        !source.acceptsPolicy(target, policy))
      _stale();
    ++_policyAttempt;
    _approved = policy;
  }

  bool get _allowInput =>
      _inputReady &&
      _approvedNow &&
      online &&
      _boot != null &&
      {
        Gate.sealed,
        Gate.pin,
        Gate.remote,
        Gate.timed,
      }.contains(_boot!.client.base.chat.access.gate);
  String? _platform;
  final Random _random = Random.secure();
  Never _stale() => throw StateError('private session unavailable');
  Components get _live => _parts ?? _stale();
  @override
  bool get online => _parts?.device.online ?? false;
  @override
  bool get leaseValid =>
      !_suspended &&
      _approvedNow &&
      online &&
      _parts?.device.currentLease == true;
  bool get _open => leaseValid && _boot?.client.base.chat.session.open == true;

  @override
  Future<Boot> attach(
    String platform,
    PublicPolicy policy,
    Surfaces view,
    void Function(String?, bool) retention,
    void Function(String) control,
  ) async {
    if (_parts != null || policy.mandatory || policy.stopAll) _stale();
    final target = switch (platform) {
      'IP' => a.Platform.ip,
      'AN' => a.Platform.an,
      'PA' => a.Platform.pa,
      'TA' => a.Platform.ta,
      'MC' => a.Platform.mc,
      'WN' => a.Platform.wn,
      'WB' => a.Platform.web,
      _ => _stale(),
    };
    final ticket = ++_instance;
    var early = false;
    var ended = false;
    final host = source.connect(platform, policy, (event) {
      if (ended) return;
      if (event == 'hostClosed') ended = true;
      if (ticket != _instance) return;
      if (_parts == null || _boot == null) {
        early = true;
        return;
      }
      const events = {
        'hostClosed',
        'revoked',
        'remote',
        'policy',
        'changed',
        'offline',
        'online',
        'lock',
        'logout',
        'refresh',
      };
      final safe = events.contains(event) ? event : 'lock';
      if (safe != 'refresh' && safe != 'online') {
        _suspended = true;
        _inputReady = false;
        ++_epoch;
        ++_renewal;
      }
      if (safe == 'refresh' || safe == 'online') {
        control(safe);
      } else {
        final active = _parts;
        try {
          active?.data.cancelAll();
        } finally {
          if (ticket == _instance && _sameParts(active, _parts)) control(safe);
        }
      }
    });
    final data = _ScopedPrivateData(host.data, () =>
        !ended && ticket == _instance && !_suspended && leaseValid &&
        ticket == _instance && !ended && !_suspended);
    final Components parts = (
      device: host.device, data: data, vault: host.vault, restart: host.restart,
      audio: host.audio, book: host.book, media: host.media,
      viewer: host.viewer, calls: host.calls,
    );
    _parts = parts;
    _ended = () => ended;
    _platform = platform;
    _approved = policy;
    M4Client? client;
    try {
      if (early || ended) _stale();
      client = M4Client(
        parts.device,
        parts.vault,
        parts.restart,
        parts.data,
        view,
        parts.data,
        parts.audio,
        parts.book,
        (v, fade) {
          if (ticket == _instance && _open) retention(v, fade);
        },
        parts.media,
        parts.viewer,
        parts.calls,
      );
      data.bind(client.base.chat.access, client.base.chat.session);
      final result = (
        client: client,
        identity: a.IdentityController(
          target,
          _IdentityPort(this, ticket, parts.device),
        ),
        devices: DeviceController(client.base.chat.access, parts.device),
        hasDevice: parts.device.hasDevice,
      );
      // The host getters may synchronously notify us before _boot is set.
      if (!online || !_approvedNow || ticket != _instance || early || ended)
        _stale();
      _boot = result;
      _suspended = false;
      return result;
    } catch (_) {
      try {
        client?.dispose();
      } finally {
        if (ticket == _instance) detach();
      }
      rethrow;
    }
  }

  @override
  Future<void> renewControl() async {
    final parts = _live, serial = ++_renewal, ticket = _epoch;
    _suspended = true;
    final block = await parts.device.renew().timeout(
      const Duration(seconds: 5),
    );
    if (serial != _renewal ||
        ticket != _epoch ||
        !_sameParts(_parts, parts) ||
        !online)
      _stale();
    final gate = _boot!.client.base.chat.access;
    if (block != null) {
      if (block.revision <= 0 ||
          !{
            Gate.revoked,
            Gate.remote,
            Gate.timed,
            Gate.pin,
          }.contains(block.next) ||
          (block.next == Gate.timed &&
              (block.delay == null || block.delay! <= Duration.zero)) ||
          !parts.device.currentControl(block.revision, block.next))
        _stale();
      // A verified PIN challenge also closes an already opened gate. A stale
      // control revision must never leave an open session readable on return.
      gate.refreshBlock(
        block.next,
        revision: block.revision,
        delay: block.delay,
      );
      if (gate.gate != block.next &&
          !(block.next == Gate.pin && gate.gate == Gate.blank))
        _stale();
    }
    if (serial != _renewal ||
        ticket != _epoch ||
        !_sameParts(_parts, parts) ||
        !online ||
        !_approvedNow)
      _stale();
    _suspended = false;
  }

  @override
  void cancelReads() {
    _inputReady = false;
    _suspended = true;
    ++_epoch;
    ++_renewal;
    final parts = _parts;
    if (parts == null) return;
    try {
      parts.data.cancelAll();
    } finally {
      parts.device.invalidateInput();
    }
  }

  @override
  void detach() {
    final parts = _parts, ended = _ended;
    ++_instance;
    _ended = null;
    _parts = null;
    _boot = null;
    _platform = null;
    _approved = null;
    _inputReady = false;
    _suspended = true;
    ++_epoch;
    ++_renewal;
    if (parts == null) return;
    try {
      parts.data.cancelAll();
    } finally {
      try {
        parts.device.invalidateInput();
      } finally {
        if (ended?.call() != true) parts.device.close();
      }
    }
  }

  @override
  Future<bool> deliverRelease(Uri url) async {
    if (url.scheme != 'https' ||
        url.host.isEmpty ||
        url.userInfo.isNotEmpty ||
        url.hasQuery ||
        url.hasFragment ||
        url.port != 443 ||
        !source.approvedDownload(url))
      return false;
    return source.openDownload(url);
  }

  @override
  String operation() {
    if (!_open) _stale();
    return List.generate(
      16,
      (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
  }

  Future<T> _login<T>(Future<T> Function(DeviceBinding) fn) async {
    final parts = _live, ticket = _epoch;
    if (!_allowInput) _stale();
    final attempt = _policyAttempt;
    final result = await fn(parts.device);
    if (ticket != _epoch ||
        attempt != _policyAttempt ||
        !_sameParts(parts, _parts) ||
        !_allowInput)
      _stale();
    return result;
  }

  @override
  Future<String> bindInput(a.Stage step, List<String> fields) async {
    if (!{
          a.Stage.number,
          a.Stage.sms,
          a.Stage.email,
          a.Stage.profile,
          a.Stage.qr,
          a.Stage.approval,
          a.Stage.edit,
        }.contains(step) ||
        fields.length > 2)
      _stale();
    final ref = await _login((d) => d.bind(step, List.unmodifiable(fields)));
    if (ref.isEmpty) _stale();
    return ref;
  }

  @override
  Future<void> bindLogin(a.Step step) async {
    if (step.flow.isEmpty ||
        step.next != a.Stage.pin ||
        !{a.Purpose.login, a.Purpose.link}.contains(step.purpose))
      _stale();
    await _login((d) => d.bindLogin(step));
  }

  @override
  Future<String> bindPair(Uint8List first, Uint8List second) async {
    try {
      if (first.length != 6 ||
          second.length != 6 ||
          _platform == 'WB' ||
          _platform == 'WN' ||
          _platform == 'MC')
        _stale();
      var differs = false;
      for (var i = 0; i < 6; i++) {
        if (first[i] > 9 || second[i] > 9) _stale();
        if (first[i] != second[i]) differs = true;
      }
      if (!differs) _stale();
      final ref = await _login((d) => d.storePair(first, second));
      if (ref.isEmpty) _stale();
      return ref;
    } finally {
      first.fillRange(0, first.length, 0);
      second.fillRange(0, second.length, 0);
    }
  }

  @override
  String? get boundNumber =>
      !_allowInput || _boot?.client.base.chat.access.showAccountActions != true
      ? null
      : _parts?.device.boundNumber;
  // A synchronous platform getter may invalidate this acquisition and return
  // after another session has already opened. Pin references, not record identity.
  T? _projectNow<T extends Object>(
    T? Function(PrivateData data, bool Function() current) read,
  ) {
    final parts = _parts, boot = _boot;
    if (parts == null || boot == null || _suspended) return null;
    final data = parts.data, client = boot.client;
    final session = client.base.chat.session;
    final instance = _instance, ticket = _epoch, epoch = session.epoch;
    bool bound() =>
        instance == _instance && ticket == _epoch && !_suspended &&
        epoch == session.epoch && identical(_boot?.client, client) &&
        identical(_parts?.device, parts.device) && identical(_parts?.data, data) &&
        identical(client.base.chat.session, session) &&
        identical(session.transport, data) && identical(client.base.chat.history.rights, data);
    try {
      final owns = session.gate.bindProjection();
      if (!bound() || session.gate.gate != Gate.opened || !_open || !bound()) return null;
      final generation = data.generation;
      bool current() => bound() && leaseValid && bound() &&
          data.generation == generation && bound() && owns(generation) && bound();
      if (!current()) return null;
      final value = read(data, current);
      return current() ? value : null;
    } catch (_) {
      // No private result or diagnostic from a failed projection reaches UI.
      return null;
    }
  }

  @override
  Widget? qrView({required bool account}) {
    if (account) return _projectNow<Widget>((d, current) => d.accountQr());
    return !_allowInput || !{'WN', 'MC', 'WB'}.contains(_platform)
        ? null
        : _live.device.loginQr();
  }

  Future<T> _read<T>(Future<T> Function(PrivateData, Stamp) fn) async {
    final parts = _live, client = _boot?.client, ticket = _epoch, instance = _instance;
    if (client == null || _suspended) _stale();
    final session = client.base.chat.session, epoch = session.epoch;
    final data = parts.data;
    bool bound() => instance == _instance && ticket == _epoch && !_suspended &&
        identical(_boot?.client, client) && identical(_parts?.device, parts.device) &&
        identical(_parts?.data, data) && identical(session.transport, data) &&
        identical(client.base.chat.history.rights, data) && session.epoch == epoch;
    final owns = session.gate.bindProjection();
    if (!bound() || !_open || !bound()) _stale();
    final generation = data.generation;
    bool current() => bound() && leaseValid && bound() &&
        data.generation == generation && bound() && owns(generation) && bound();
    if (!current()) _stale();
    final result = await session.withSession((stamp) async {
      if (!stamp.valid || stamp.generation != generation || !current()) _stale();
      final value = await fn(data, stamp);
      if (!current()) _stale();
      return (value: value);
    });
    if (result == null || !current()) _stale();
    return result.value;
  }

  @override
  bool get supportsDeviceWake {
    try {
      if (!_allowInput || !{'IP', 'AN', 'TA', 'PA'}.contains(_platform))
        return false;
      final data = _parts?.data;
      if (data is! _ScopedPrivateData) return false;
      final Object source = data._store;
      return source is WakeChoice;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<bool> chooseDeviceWake(bool allow) async {
    try {
      if (!supportsDeviceWake) return false;
      return await _read<bool>((d, stamp) async {
        if (d is! _ScopedPrivateData) return false;
        final Object source = d._store;
        if (source is! WakeChoice) return false;
        final verify = d._claim(stamp);
        if (verify == null || !verify() || !supportsDeviceWake) return false;
        final result = await source.chooseWake(stamp, allow);
        return verify() && supportsDeviceWake && result;
      });
    } catch (_) {
      return false;
    }
  }

  @override
  Future<Scan?> scanLogin() {
    if (!{'IP', 'AN'}.contains(_platform)) _stale();
    return _read((d, s) => d.scan(s));
  }

  @override
  Future<bool> changeAccount(a.Purpose purpose) {
    if (!{
      a.Purpose.phone,
      a.Purpose.email,
      a.Purpose.openPin,
      a.Purpose.erasePin,
    }.contains(purpose))
      _stale();
    return _read((d, s) => d.change(s, purpose, operation()));
  }

  @override
  Future<bool> logout() async {
    if (!_open) return false;
    final ticket = _instance,
        parts = _live,
        session = _boot!.client.base.chat.session;
    final epoch = _epoch, sessionEpoch = session.epoch;
    var committed = false;
    await session.gate.read<bool>(
      (stamp) async {
        final ok = await parts.data.revoke(stamp, operation());
        return ok;
      },
      (ok) {
        committed = ok;
      },
      // Revocation itself may close the lease. Never apply a late result to
      // another binding, another session epoch or a resumed UI.
      (ok) {
        if (!session.open) committed = ok;
      },
    );
    if (!committed ||
        ticket != _instance ||
        epoch != _epoch ||
        !_sameParts(parts, _parts) ||
        sessionEpoch != session.epoch)
      return false;
    _suspended = true;
    _inputReady = false;
    _boot?.client.security(Signal.logout);
    return true;
  }

  @override
  Future<Options> preferences() => _read((d, s) => d.options(s));
  @override
  Future<bool> setIdle(int minutes) {
    if (_platform != 'WB' || !{1, 5, 15, 30}.contains(minutes)) _stale();
    return _read((d, s) => d.idle(s, minutes, operation()));
  }

  @override
  Future<bool> syncContacts(bool enabled, {int? settingsRevision}) {
    final client = _boot?.client;
    if (client == null) _stale();
    final epoch = _epoch, instance = _instance;
    return _read((d, s) async {
      bool bound() => identical(_boot?.client, client) && identical(_parts?.data, d) &&
          epoch == _epoch && instance == _instance && !_suspended;
      if (!bound()) _stale();
      late final bool Function() current;
      late final Options fresh;
      final ready = await client.base.chat.contacts.changeSettings((valid) async {
        if (!valid() || !bound() || !s.valid) return false;
        current = valid;
        fresh = await d.options(s);
        return valid() && bound() && s.valid;
      });
      if (!ready || !current() || !bound() || !s.valid) return false;
      final version = fresh.consentVersion;
      if (version < 0 || version >= 9007199254740991) return false;
      if (settingsRevision == null) {
        if (fresh.restarted || fresh.asked || fresh.contacts) return false;
      } else if (settingsRevision != version || fresh.contacts == enabled) {
        return false;
      }
      final op = operation();
      if (op.isEmpty || !current() || !bound() || !s.valid) return false;
      final accepted = await client.base.chat.contacts.setConsent(
        enabled,
        version,
        op,
        restarted: fresh.restarted,
        explicit: settingsRevision != null,
      );
      return accepted && bound();
    });
  }
  @override
  Future<PrivacyValue> privacy(String field) =>
      _read((d, s) => d.privacy(s, field));
  @override
  Future<List<({String id, String name})>> blocked() =>
      _read((d, s) => d.blocks(s));
  @override
  Future<bool> setBlock(String id, bool block) => _read((d, s) async {
    final client = _boot?.client;
    if (client == null || d is! _ScopedPrivateData ||
        id.isEmpty || id.trim() != id) return false;
    final session = client.base.chat.session;
    final instance = _instance, ticket = _epoch, epoch = session.epoch;
    bool bound() => instance == _instance && ticket == _epoch && !_suspended &&
        identical(_boot?.client, client) && identical(_parts?.data, d) &&
        identical(client.base.chat.session, session) &&
        identical(session.transport, d) && session.epoch == epoch;
    bool current() => bound() && s.valid && bound();
    if (!current()) return false;
    final directory = d.featurePort<DirectoryPort>(session);
    if (directory == null || !current()) return false;
    final rule = await directory.blockingPolicy(session, id);
    if (!current() || rule == null) return false;
    final revision = rule.revision;
    if (revision < 0 || revision >= 9007199254740991) return false;
    final allow = Set<String>.unmodifiable(rule.allow);
    final deny = Set<String>.unmodifiable(rule.deny);
    if (!current()) return false;
    final op = operation();
    if (!current() || op.isEmpty) return false;
    final result = await client.base.chat.profile.updatePrivacy(
      rule.field,
      rule.audience,
      allow,
      deny,
      revision,
      op,
      blockPeer: id,
      block: block,
    );
    return current() && result == revision + 1;
  });
  @override
  Future<bool> refresh(Change event, int epoch) =>
      _read((d, s) => d.update(s, event, epoch));
  @override
  RowView? room(String id) {
    if (id.isEmpty) return null;
    return _projectNow<RowView>((d, current) {
      final row = d.row(id);
      return current() && row?.id == id ? row : null;
    });
  }

  bool _visible(PrivateData d, Document doc, bool Function() current) {
    if (doc.room.isEmpty || doc.id.isEmpty || doc.revision < 1 ||
        doc.kind == 'removed' || !current()) return false;
    final now = d.trustedNow();
    if (!current() || now == null ||
        (doc.expires != null && !doc.expires!.isAfter(now))) return false;
    return d.visible(doc) && current();
  }

  @override
  LineView? project(Document doc) =>
      _projectNow<LineView>((d, current) {
        if (doc.kind == 'removed' || doc.kind == 'peer.restarted') {
          if (!current() || doc.room.isEmpty || doc.id.isEmpty ||
              doc.revision < 1 || doc.sender.isNotEmpty ||
              doc.fields.isNotEmpty || !d.visible(doc) || !current()) return null;
          final expires = doc.expires;
          if (expires != null) {
            final now = d.trustedNow();
            if (!current() || now == null || !now.isBefore(expires)) return null;
          }
          if (!current() || !d.visible(doc) || !current()) return null;
          return (
            id: doc.id,
            body: '',
            kind: doc.kind,
            sender: '',
            state: '',
            origin: null,
            excerpt: null,
            revision: doc.revision,
            mine: false,
            pinned: false,
            removed: doc.kind == 'removed',
            edited: false,
            editable: false,
            canRemoveForAll: false,
            reactionCounts: const <String, int>{},
            sent: doc.sent,
          );
        }
        if (!_visible(d, doc, current)) return null;
        final line = d.line(doc);
        if (!current() || line == null || line.id != doc.id ||
            line.revision != doc.revision || !_visible(d, doc, current)) return null;
        return line;
      });

  @override
  String? snippet(Hit match) {
    if (match.room.isEmpty || match.id.isEmpty || match.revision < 1 ||
        match.start < 0 || match.end <= match.start) return null;
    return _projectNow<String>((d, current) {
      // A preview can be built before the tap guard runs. The owner of
      // the search result must still recognize this exact hit.
      final history = _boot?.client.base.chat.history;
      if (history == null) return null;
      bool issued() => current() &&
          identical(history.jump(<Hit>[match], 0, 1), match) && current();
      if (!issued()) return null;
      final doc = d.document(match.room, match.id);
      if (!current() || doc == null || doc.room != match.room ||
          doc.id != match.id || doc.revision != match.revision ||
          !_visible(d, doc, current) || !d.fieldAllowed(doc, match.field) ||
          !current()) return null;
      final text = doc.fields[match.field];
      if (text == null || match.end > text.length) return null;
      final slice = text.substring(match.start, match.end);
      if (!_visible(d, doc, current) || !d.fieldAllowed(doc, match.field) ||
          !current()) return null;
      return issued() ? slice : null;
    });
  }

  @override
  String? peek(String ref) => ref.isEmpty
      ? null
      : _projectNow<String>((d, current) => d.preview(ref));
  @override
  Future<Sealed> seal(
    String room,
    String body, {
    String? quote,
    String? excerpt,
  }) async {
    if (room.isEmpty || body.isEmpty || quote == null && excerpt != null)
      _stale();
    final result = await _read(
      (d, s) => d.encrypt(s, room, body, quote, excerpt),
    );
    if (result.ref.isEmpty ||
        result.ref == body ||
        result.excerpt != null && result.excerpt == excerpt)
      _stale();
    return result;
  }

  @override
  Future<String> sealDraft(String room, String body) async {
    if (room.isEmpty || body.isEmpty) _stale();
    final ref = await _read((d, s) => d.encryptDraft(s, room, body));
    if (ref.isEmpty || ref == body) _stale();
    return ref;
  }

  @override
  Future<({String body, int revision})> draft(String room) =>
      _read((d, s) => d.draft(s, room));
  @override
  Future<bool> locate(String room, String id) =>
      _read((d, s) => d.locate(s, room, id));
  @override
  Future<bool> applySelection(
    String source,
    Map<String, int> messages,
    String action, {
    String? dest,
    bool showAuthor = false,
    bool both = false,
  }) {
    final copy = Map<String, int>.unmodifiable(messages);
    if (source.isEmpty ||
        copy.isEmpty ||
        copy.entries.any((m) => m.key.isEmpty || m.value < 1 ||
            m.value > 9007199254740991) ||
        !{'delete', 'forward'}.contains(action) ||
        action == 'forward' && (dest == null || dest.isEmpty || both) ||
        action == 'delete' && (dest != null || showAuthor))
      _stale();
    if (action == 'forward' && copy.length == 1) {
      return _read<bool>((d, s) async {
        final client = _boot?.client;
        if (d is! _ScopedPrivateData || client == null) return false;
        return d._copySingle(s, source, copy, dest!, showAuthor, client,
            () => identical(_boot?.client, client), () => operation());
      }).catchError((Object _) => false);
    }
    return _read(
      (d, s) =>
          d.batch(s, source, copy, action, dest, showAuthor, both, operation()),
    );
  }

  @override
  Future<List<String>> details(String room, String message) =>
      _read((d, s) => d.details(s, room, message));
  @override
  Future<bool> attachItem(String room, String kind, Object? value) =>
      _read((d, s) => d.attach(s, room, kind, value, operation()));
  @override
  Future<bool> microphone() => _read((d, s) => d.microphone(s));
}

// Confirmation covers local references and cache only, not OS-level erasure.
abstract interface class ProtectedPrivateStore implements PrivateData {
  // Trusted per-device authority. Recheck revocation on every call and return
  // the exact currently authorized Stamp for this purpose, room and reference.
  Stamp? authorizeReference({
    required String purpose,
    required String room,
    required String ref,
  });

  ({
    Object challenge,
    int generation,
    int turn,
    bool referencesInvalidated,
    bool cacheWiped,
  }) revokeAndConfirm({
    required Object challenge,
    required int generation,
    required int turn,
  });
}

final class _PrivateStoreState {
  int epoch = 0;
  bool cutting = false, failed = false;
}

// The approved host retains the E2EE keys and its device store. No private
// payload, QR or plaintext index is cached in this authority boundary.
final class _ScopedPrivateData
    implements PrivateData, DeviceTargets, DeviceReceipts, FeatureResolver {
  final _transfers = <_M2Exchange>{};
  final _private = PrivateTransfers();
  final PrivateData _store;
  final bool Function() _live;
  AccessController? _gate;
  ChatSession? _session;
  final _pending = <Object, Completer<void>>{};
  int _turn = 0;
  bool _cutting = false, _poisoned = false;
  static final _states = Expando<_PrivateStoreState>();
  final _PrivateStoreState _state;
  _ScopedPrivateData(this._store, this._live)
      : _state = _states[_store] ??= _PrivateStoreState() {
    _poisoned = _store is! ProtectedPrivateStore || _state.cutting || _state.failed;
  }

  bool get _unavailable => _cutting || _poisoned || _state.cutting || _state.failed;

  void bind(AccessController gate, ChatSession session) {
    if (_gate != null || _session != null || _unavailable ||
        !identical(session.transport, this) || !identical(session.gate, gate))
      _deny();
    _gate = gate;
    _session = session;
  }

  @override
  T? featurePort<T extends Object>(ChatSession owner) {
    try {
      final session = _session, sources = _store;
      if (session == null || !identical(owner, session) ||
          !identical(session.transport, this) || !identical(session.gate, _gate) ||
          sources is! FeatureSources || _unavailable) return null;
      final epoch = session.epoch;
      if (!session.open || session.epoch != epoch) return null;
      final valid = _claim(null);
      if (valid == null) return null;
      final access = _FeatureTurn(this, session, epoch, valid);
      if (!access._current(owner)) return null;
      final port = bindFeature<T>(access, sources as FeatureSources);
      return access._current(owner) ? port : null;
    } catch (_) {
      return null;
    }
  }

  Never _deny() => throw StateError('private turn unavailable');

  bool Function()? _claim(Stamp? stamp) {
    final gate = _gate;
    if (gate == null || _unavailable || stamp != null && !stamp.valid) return null;
    final epoch = _state.epoch;
    final turn = _turn, admitted = gate.bindDataRead(), retained = gate.bindReadTurn();
    bool same() => !_unavailable && epoch == _state.epoch && turn == _turn &&
        identical(gate, _gate) && retained();
    if (!same() || !_live() || !same()) return null;
    final generation = _store.generation;
    bool valid() => same() && generation > 0 && _live() && same() &&
        generation == _store.generation && same() && admitted(stamp, generation) && same();
    return valid() ? valid : null;
  }

  T? _project<T extends Object>(T? Function() read) {
    try {
      final valid = _claim(null);
      if (valid == null) return null;
      final value = read();
      return valid() ? value : null;
    } catch (_) {
      return null;
    }
  }

  Future<T> _run<T>(Stamp stamp, Future<T> Function() work) async {
    final valid = _claim(stamp);
    if (valid == null) _deny();
    final id = Object(), stop = Completer<void>();
    _pending[id] = stop;
    bool owns() => identical(_pending[id], stop) && valid() && identical(_pending[id], stop);
    try {
      if (!owns()) _deny();
      // Attach to both futures even when work synchronously triggers a cut.
      // Cancellation of the local wait is not a remote failure receipt.
      final result = await Future.any<({T value})?>([
        work().then<({T value})?>((v) {
          if (owns()) return (value: v);
          if (v is SealedBlock) v.clear();
          return null;
        }),
        stop.future.then<({T value})?>((_) => null),
      ]);
      if (result == null) _deny();
      if (!owns()) {
        final v = result.value;
        if (v is SealedBlock) v.clear();
        _deny();
      }
      return result.value;
    } catch (_) {
      if (!owns()) _deny();
      rethrow;
    } finally {
      _pending.remove(id);
    }
  }

  @override
  void cancelAll() {
    if (_cutting) return;
    final retiring = _turn++;
    final ownsCut = !_state.cutting;
    _cutting = true;
    _state.cutting = true;
    ++_state.epoch;
    void fail() {
      _poisoned = true;
      _state.failed = true;
    }
    try {
      final waiting = _pending.values.toList(growable: false);
      _pending.clear();
      final transfers = _transfers.toList(growable: false);
      _transfers.clear();
      final store = _store;
      int? generation;
      try {
        if (ownsCut) {
          try { generation = store.generation; } catch (_) { fail(); }
        } else {
          fail();
        }
        for (final stop in waiting) {
          try { stop.complete(); } catch (_) { fail(); }
        }
        for (final transfer in transfers) {
          try { transfer.close(); } catch (_) { fail(); }
        }
        try { _private.cancelAll(); } catch (_) { fail(); }
      } finally {
        if (ownsCut) {
          try { store.cancelAll(); } catch (_) { fail(); }
        }
      }
      if (!ownsCut) return;
      if (store is! ProtectedPrivateStore || generation == null || generation <= 0) {
        fail();
        return;
      }
      final challenge = Object();
      final receipt = store.revokeAndConfirm(
        challenge: challenge,
        generation: generation,
        turn: retiring,
      );
      if (!identical(receipt.challenge, challenge) ||
          receipt.generation != generation || receipt.turn != retiring ||
          !receipt.referencesInvalidated || !receipt.cacheWiped) {
        fail();
      }
    } catch (_) {
      // Keep the store closed while allowing the caller's cleanup to continue.
      fail();
    } finally {
      if (ownsCut) _state.cutting = false;
      _cutting = false;
    }
  }

  @override
  Future<T> request<T>(Stamp scope, String operation, Map<String, Object> fields, String? id) {
    if (operation.isEmpty || id == '') _deny();
    final frozen = Map<String, Object>.unmodifiable(fields);
    if (_private.handles(operation)) {
      return _run<T>(scope, () async {
        final valid = _claim(scope), source = _store;
        if (valid == null || source is! ProtectedPrivateData) _deny();
        return _private.run<T>(scope, source, valid, operation, frozen, id);
      });
    }
    if (!_M2Exchange.routes.containsKey(operation)) {
      return _run(scope, () => _store.request<T>(scope, operation, frozen, id));
    }
    return _run<T>(scope, () async {
      final valid = _claim(scope), source = _store;
      if (valid == null || source is! ProtectedPrivateData) _deny();
      final wire = Map<String, Object>.of(frozen);
      ViewAccess? view;
      if (_M2Exchange._object(operation)) {
        final handle = wire.remove('_access'); // cancellation capability, never serialized
        if (handle is! ViewAccess || handle.revoked || handle.room != wire['room'] ||
            handle.reference != wire['reference'] || handle.epoch != wire['epoch']) _deny();
        view = handle;
      }
      bool live() => view?.revoked != true && valid() && view?.revoked != true;
      final transfer = _M2Exchange(source, scope, live);
      _transfers.add(transfer);
      void Function()? detach;
      try {
        detach = view?.onCut(transfer.close);
        final result = await transfer.execute<T>(operation, wire, id);
        if (operation == 'syncEvents' && result is Delta && result.snapshot &&
            result.generation == scope.generation && result.changes.isEmpty) {
          unawaited(Future<void>(() async {
            try {
              if (valid()) await source.reconcileSends(scope, valid);
            } catch (_) {}
          }));
        }
        return result;
      } finally {
        detach?.call();
        _transfers.remove(transfer);
        transfer.close();
      }
    });
  }

  @override
  PendingReceipt? pendingReceipt(Stamp stamp) {
    final valid = _claim(stamp), source = _store;
    if (valid == null || source is! ProtectedPrivateData) return null;
    final item = source.pendingReceipt(stamp);
    if (item == null || item.preview || item.read && !item.pairAllowed || !valid()) return null;
    bool current() => valid() && item.current() && valid();
    if (!current()) return null;
    return (room: item.room, message: item.message, key: item.key, revision: item.revision,
        read: item.read, preview: item.preview, pairAllowed: item.pairAllowed,
        current: current, record: () => current() && item.record());
  }

  @override
  TargetChange? pendingTarget(Stamp stamp) {
    final valid = _claim(stamp), source = _store;
    if (valid == null || source is! ProtectedPrivateData) return null;
    final item = source.pendingTarget(stamp);
    if (item == null || !valid()) return null;
    bool current() => valid() && item.current() && valid();
    if (!current()) return null;
    return (platform: item.platform, environment: item.environment, handle: item.handle,
        revision: item.revision, operation: item.operation, current: current,
        record: (int revision) => revision == item.revision + 1 && current() && item.record(revision));
  }

  @override
  int get generation => _project(() => _store.generation) ?? 0;
  @override
  DateTime? trustedNow() => _project(_store.trustedNow);
  bool _documentAllowed(Document doc, bool Function() valid,
      {Stamp? expected, SearchField? requested, void Function(Stamp)? retain}) {
    if (doc.room.trim().isEmpty || doc.id.trim().isEmpty || doc.revision <= 0 ||
        !valid()) return false;
    final purpose = 'document:${doc.revision}';
    final stamp = _authorizeReference(valid, expected, purpose, doc.room, doc.id);
    if (!_store.visible(doc) || !valid()) return false;
    for (final field in doc.fields.keys) {
      if (!_store.fieldAllowed(doc, field) || !valid()) return false;
    }
    if (requested != null && !doc.fields.containsKey(requested) &&
        (!_store.fieldAllowed(doc, requested) || !valid())) return false;
    final now = _store.trustedNow();
    if (!valid() || now == null ||
        (doc.expires != null && !now.isBefore(doc.expires!))) return false;
    _authorizeReference(valid, stamp, purpose, doc.room, doc.id);
    retain?.call(stamp);
    return valid();
  }

  @override
  bool visible(Document doc) => _project(() {
    final valid = _claim(null);
    return valid != null && _documentAllowed(doc, valid);
  }) == true;
  @override
  bool fieldAllowed(Document doc, SearchField field) => _project(() {
    final valid = _claim(null);
    return valid != null && _documentAllowed(doc, valid, requested: field);
  }) == true;
  @override
  Future<bool> fetchOnTap(Document doc) async {
    try {
      if (!const {'image', 'video', 'file', 'voice'}.contains(doc.kind)) return false;
      final valid = _claim(null);
      late final Stamp stamp;
      if (valid == null ||
          !_documentAllowed(doc, valid, retain: (value) => stamp = value)) return false;
      final fetched = await _store.fetchOnTap(doc);
      return valid() && fetched && _documentAllowed(doc, valid, expected: stamp);
    } catch (_) {
      return false;
    }
  }
  @override
  RowView? row(String id) => id.isEmpty ? null : _project(() => _store.row(id));
  @override
  LineView? line(Document doc) => _project(() {
    final valid = _claim(null);
    late final Stamp stamp;
    if (valid == null ||
        !_documentAllowed(doc, valid, retain: (value) => stamp = value)) return null;
    final value = _store.line(doc);
    return valid() && _documentAllowed(doc, valid, expected: stamp) ? value : null;
  });
  @override
  Document? document(String room, String id) => _project(() {
    if (room.trim().isEmpty || id.trim().isEmpty) return null;
    final valid = _claim(null);
    if (valid == null) return null;
    final value = _store.document(room, id);
    return valid() && value != null && value.room == room && value.id == id &&
        _documentAllowed(value, valid) ? value : null;
  });
  Stamp _authorizeReference(bool Function() valid, Stamp? expected,
      String purpose, String room, String ref) {
    final store = _store;
    if (store is! ProtectedPrivateStore || !valid()) _deny();
    final stamp = store.authorizeReference(purpose: purpose, room: room, ref: ref);
    if (stamp == null || expected != null && !identical(stamp, expected) || !valid()) _deny();
    final current = _claim(stamp);
    if (current == null || !current() || !valid()) _deny();
    return stamp;
  }

  @override
  String? preview(String ref) => ref.trim().isEmpty ? null : _project(() {
    final valid = _claim(null);
    if (valid == null) return null;
    final stamp = _authorizeReference(valid, null, 'preview', '', ref);
    final value = _store.preview(ref);
    _authorizeReference(valid, stamp, 'preview', '', ref);
    return value;
  });
  @override
  Widget? accountQr() => _project(_store.accountQr);
  @override
  Future<Options> options(Stamp stamp) =>
      _run(stamp, () => _store.options(stamp));
  @override
  Future<bool> idle(Stamp stamp, int minutes, String op) =>
      _run(stamp, () => _store.idle(stamp, minutes, op));
  @override
  Future<bool> contacts(Stamp stamp, bool enabled, String op) =>
      _run(stamp, () => _store.contacts(stamp, enabled, op));
  @override
  Future<PrivacyValue> privacy(Stamp stamp, String field) =>
      _run(stamp, () => _store.privacy(stamp, field));
  @override
  Future<List<({String id, String name})>> blocks(Stamp stamp) =>
      _run(stamp, () => _store.blocks(stamp));
  @override
  Future<bool> block(Stamp stamp, String id, bool enabled, String op) =>
      _run(stamp, () => _store.block(stamp, id, enabled, op));
  @override
  Future<bool> update(Stamp stamp, Change event, int epoch) =>
      _run(stamp, () => _store.update(stamp, event, epoch));
  @override
  Future<Sealed> encrypt( Stamp stamp, String room, String body, String? quote, String? excerpt, ) =>
      _run(stamp, () => _store.encrypt(stamp, room, body, quote, excerpt));
  @override
  Future<String> encryptDraft(Stamp stamp, String room, String body) async {
    if (room.trim().isEmpty) _deny();
    final valid = _claim(stamp);
    if (valid == null) _deny();
    final ref = await _run(stamp, () {
      _authorizeReference(valid, stamp, 'draft_write', room, '');
      return _store.encryptDraft(stamp, room, body);
    });
    if (ref.trim().isEmpty || ref == body) _deny();
    _authorizeReference(valid, stamp, 'draft_write', room, '');
    _authorizeReference(valid, stamp, 'draft_text', room, ref);
    return ref;
  }
  @override
  Future<({String body, int revision})> draft(Stamp stamp, String room) async {
    if (room.trim().isEmpty) _deny();
    final valid = _claim(stamp);
    if (valid == null) _deny();
    final value = await _run(stamp, () {
      _authorizeReference(valid, stamp, 'draft_read', room, '');
      return _store.draft(stamp, room);
    });
    _authorizeReference(valid, stamp, 'draft_read', room, '');
    return value;
  }
  @override
  Future<bool> locate(Stamp stamp, String room, String id) =>
      _run(stamp, () => _store.locate(stamp, room, id));
  @override
  Future<bool> batch( Stamp stamp, String room, Map<String, int> revisions, String action, String? dest, bool author, bool both, String op, ) =>
      _run(stamp, () => _store.batch(stamp, room, Map<String, int>.unmodifiable(revisions), action, dest, author, both, op));
  @override
  Future<List<String>> details(Stamp stamp, String room, String id) =>
      _run(stamp, () => _store.details(stamp, room, id));
  @override
  Future<bool> attach( Stamp stamp, String room, String kind, Object? value, String op, ) =>
      _run(stamp, () => _store.attach(stamp, room, kind, value, op));
  @override
  Future<bool> microphone(Stamp stamp) =>
      _run(stamp, () => _store.microphone(stamp));
  @override
  Future<Scan?> scan(Stamp stamp) =>
      _run(stamp, () => _store.scan(stamp));
  @override
  Future<bool> change(Stamp stamp, a.Purpose purpose, String op) =>
      _run(stamp, () => _store.change(stamp, purpose, op));
  @override
  Future<bool> revoke(Stamp stamp, String op) =>
      _run(stamp, () => _store.revoke(stamp, op));
}

// Issued inside the protected A3 session, never from a public catalog or UI.
// Recheck the exact request and device lease at use; never log either header.
typedef SessionProof = ({
  Stamp stamp, Uri origin, String bearer, String proof, bool Function() current,
});
// Only the trusted native adapter may issue this capability after an atomic
// durable reservation per account/device/generation for the exact request
// and a revalidated session. Refuse unresolved or mismatched requests.
// Release is nonthrowing and local only. It never clears durable pending state.
typedef ProtectedSend = ({
  String key, String method, Uri uri, String body, SessionProof proof,
  bool Function(Map<String, Object>) recordReceipt,
  bool Function(int status) recordRefusal,
  void Function() release,
});
abstract interface class ProtectedPrivateData implements PrivateData, DeviceTargets, DeviceReceipts {
  ProtectedSend? bindSend(Stamp stamp, String method, Uri uri, String body, String key);
  // Bounded, read-only ReconcileSend after reopen while the session is current.
  // Never replay an unknown send.
  Future<void> reconcileSends(Stamp stamp, bool Function() current);
  // At dispatch recheck any pending operation (including OS consent, push
  // handle or receipt) against the exact key, method, URI and payload.
  SessionProof? proofFor(Stamp stamp, String method, Uri uri, String? body, String? key);
}

final class _M2Exchange {
  static const routes = <String, (String, String)>{
    'sendMessage': ('POST', '/v1/messages'),
    'messageReceipt': ('PUT', '/v1/messages/{id}/receipt'),
    'editMessage': ('PATCH', '/v1/messages/{id}'),
    'messageAction': ('POST', '/v1/messages/{id}/actions'),
    'removeMessage': ('POST', '/v1/messages/{id}/remove'),
    'retentionPolicy': ('PUT', '/v1/retention/{id}'),
    'saveDraft': ('PUT', '/v1/sync/drafts/{id}'),
    'contactConsent': ('PUT', '/v1/contacts/consent'),
    'syncContacts': ('POST', '/v1/contacts/sync'),
    'resolveContact': ('POST', '/v1/contacts/resolve'),
    'putContact': ('PUT', '/v1/contacts/{id}'),
    'alertSettings': ('PUT', '/v1/alerts/preferences'),
    'bindTarget': ('PUT', '/v1/alerts/targets'),
    'syncEvents': ('GET', '/v1/sync'),
    'reserveSpace': ('POST', '/v1/quota/reserve'),
    'readObject': ('POST', '/v1/objects/read'),
    'readSealedBlock': ('POST', '/v1/objects/block'),
    'beginObject': ('POST', '/v1/objects/begin'),
    'signPart': ('POST', '/v1/objects/part'),
    'finishObject': ('POST', '/v1/objects/finish'),
    'publishAttachment': ('POST', '/v1/objects/publish'),
    'listMedia': ('POST', '/v1/objects/library'),
  };
  final ProtectedPrivateData store;
  final Stamp stamp;
  final bool Function() owns;
  _M2Exchange(this.store, this.stamp, this.owns);
  void Function()? _cancel;
  bool _closed = false;
  void close() {
    if (_closed) return;
    _closed = true;
    final fn = _cancel;
    _cancel = null;
    fn?.call();
  }

  Never _reject() => throw const FormatException();
  static bool text(Object? v) => v is String && v.isNotEmpty;
  static bool flag(Object? v) => v is bool;
  static bool positive(Object? v) => v is int && v > 0 && v <= 9007199254740991;
  static bool revision(Object? v) => v is int && v >= 0 && v <= 9007199254740991;
  static bool array(Object? v) => v is List && v.every(text) && v.toSet().length == v.length;
  void shape(Map fields, Map<String, bool Function(Object?)> validators, List<String> requiredKeys) {
    if (!requiredKeys.every(fields.containsKey)) _reject();
    for (final e in fields.entries) {
      if (validators[e.key]?.call(e.value) != true) _reject();
    }
  }

  static bool _object(String op) => op == 'readObject' || op == 'readSealedBlock';
  void _input(String op, Map<String, Object> values, String? key) {
    if (_object(op)) {
      final block = op == 'readSealedBlock';
      shape(values, {'room': text, 'reference': text, 'epoch': positive,
          if (block) 'permit': text, if (block) 'offset': revision},
          ['room','reference','epoch', if (block) 'permit', if (block) 'offset']);
      if (key != null || block && (values['offset'] as int) % SealedBlock.size != 0) _reject();
      return;
    }
    if (ObjectFields.operations.contains(op)) {
      ObjectFields.input(op, values, key);
      return;
    }
    switch (op) {
      case 'reserveSpace':
        shape(values, {'object': text, 'bytes': (v) => v is int && v > 0 && v <= 2000000000,
          'kind': const {'image','video','file','voice'}.contains}, ['object','bytes','kind']);
        break;
      case 'sendMessage':
        shape(values, {'chat': text, 'client_message_id': text, 'kind': text, 'envelope': text, 'quote_id': text, 'quote_version': positive, 'quote_envelope': text, 'draft_version': positive, 'object_ref': text, 'revision': revision}, ['chat', 'client_message_id', 'kind', 'envelope', 'revision']);
        break;
      case 'messageReceipt':
        shape(values, {'chat': text, 'receipt': text, 'revision': revision}, ['chat', 'receipt', 'revision']);
        break;
      case 'editMessage':
        shape(values, {'chat': text, 'envelope': text, 'revision': positive}, ['chat', 'envelope', 'revision']);
        break;
      case 'messageAction':
        if (values['action'] == 'react') {
          shape(values, {'chat': text, 'action': text, 'revision': positive,
            'emoji': (v) => v is String && utf8.encode(v).length <= 64 &&
                !RegExp(r'[\x00-\x1f\x7f-\x9f\uD800-\uDFFF\uFFFD]', unicode: true).hasMatch(v)},
            ['chat', 'action', 'revision', 'emoji']);
        } else {
          shape(values, {'chat': text, 'action': const {'pin','unpin'}.contains, 'revision': positive,
            'visibility': const {'self','all'}.contains}, ['chat', 'action', 'revision', 'visibility']);
        }
        break;
      case 'removeMessage':
        shape(values, {'chat': text, 'revision': positive, 'visibility': const {'self','all'}.contains},
          ['chat', 'revision', 'visibility']);
        break;
      case 'retentionPolicy':
        shape(values, {'amount': revision, 'unit': const {'off','minute','hour','day','month','year'}.contains,
          'revision': positive}, ['amount', 'unit', 'revision']);
        if ((values['amount'] == 0) != (values['unit'] == 'off')) _reject();
        break;
      case 'saveDraft':
        shape(values, {'sealed_text': text, 'revision': revision}, ['revision']);
        break;
      case 'contactConsent':
        shape(values, {'enabled': flag, 'revision': revision, 'explicit_settings': flag}, ['enabled', 'revision']);
        break;
      case 'syncContacts':
        shape(values, {'consent_version': positive, 'numbers': array}, ['consent_version', 'numbers']);
        break;
      case 'resolveContact':
        shape(values, {'by': text, 'selector': text}, ['by', 'selector']);
        break;
      case 'putContact':
        shape(values, {'by': text, 'selector': text, 'alias_envelope': text, 'revision': revision}, ['by', 'selector', 'revision']);
        break;
      case 'alertSettings':
        shape(values, {'kinds': array, 'sound': flag, 'vibrate': flag, 'badge': flag, 'tone': text, 'ring': text, 'chat': text, 'mute_until': text, 'replies': flag, 'mentions': flag, 'revision': revision, 'mute': text}, ['kinds', 'sound', 'vibrate', 'badge', 'tone', 'ring', 'revision']);
        break;
      case 'bindTarget':
        shape(values, {'platform': text, 'environment': text, 'push_handle': text, 'enabled': flag, 'revision': revision}, ['platform', 'environment', 'enabled', 'revision']);
        break;
      case 'syncEvents':
        shape(values, {'cursor': text, 'generation': positive, 'limit': positive}, ['generation','limit']);
        if (values['generation'] != stamp.generation || (values['limit'] as int) > 100) _reject();
        break;
      default: _reject();
    }
    if (values.containsKey('by') && !{'phone','username','qr'}.contains(values['by'])) _reject();
    if (op == 'bindTarget' && values['enabled'] != values.containsKey('push_handle')) _reject();
    if (op == 'messageReceipt' && !{'delivered','read'}.contains(values['receipt'])) _reject();
    if (op == 'sendMessage') {
      final quote = values.containsKey('quote_id');
      if (key != values['client_message_id'] || quote != values.containsKey('quote_version') ||
          quote != values.containsKey('quote_envelope') ||
          !{'text','image','video','file','voice','location','contact','poll'}.contains(values['kind']) ||
          {'image','video','file','voice'}.contains(values['kind']) != values.containsKey('object_ref')) _reject();
    }
    if (op == 'alertSettings') {
      final mute = values['mute'];
      if (values.containsKey('chat') != (mute != null) ||
          mute != null && !{'off','forever','timed'}.contains(mute) ||
          (mute == 'timed') != values.containsKey('mute_until') ||
          mute == 'timed' && DateTime.tryParse(values['mute_until'] as String)?.isUtc != true ||
          !(values['kinds'] as List).every({'direct','group','call','joined','reply','reaction','mention'}.contains)) _reject();
    }
  }

  Object _decode(String op, Map<String,dynamic> data, String? resource) {
    if (ObjectFields.operations.contains(op)) {
      ObjectFields.reply(op, data);
      if (op == 'beginObject') return Upload(data['object'], data['deadline']);
      if (op == 'signPart') return Permit(data['permit'], data['deadline']);
      if (op == 'publishAttachment') return Sent(data['receipt'], data['reference'], data['sequence']);
      return Map<String, Object>.unmodifiable(data);
    }
    if (op == 'reserveSpace') {
      shape(data, {'reservation': text, 'deadline': text}, ['reservation','deadline']);
      final deadline = data['deadline'] as String;
      if (!RegExp(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$').hasMatch(deadline)) _reject();
      final parsed = DateTime.tryParse(deadline);
      if (parsed == null || !parsed.isUtc || !parsed.toIso8601String().startsWith(deadline.substring(0, 19))) _reject();
      return Map<String, Object>.unmodifiable(data);
    }
    if (op == 'readObject') {
      shape(data, {'permit': text,'deadline': text}, ['permit','deadline']);
      if (DateTime.tryParse(data['deadline'] as String)?.isUtc != true) _reject();
      return Permit(data['permit'], data['deadline']);
    }
    if (op == 'readSealedBlock') {
      shape(data, {'offset': revision, 'total': positive, 'sealed': text}, ['offset','total','sealed']);
      final offset = data['offset'] as int, total = data['total'] as int;
      final encoded = data['sealed'] as String;
      if (offset >= total || offset % SealedBlock.size != 0 || encoded.length > 262144) _reject();
      final bytes = base64Decode(encoded);
      if (base64Encode(bytes) != encoded || bytes.length != min(SealedBlock.size, total - offset)) {
        bytes.fillRange(0, bytes.length, 0);
        _reject();
      }
      return SealedBlock(offset, total, bytes);
    }
    if (op == 'syncEvents') {
      shape(data, {'cursor': text, 'more': flag, 'through': revision, 'generation': positive,
        'snapshot': flag, 'rows': (v) => v is List && v.length <= 100},
        ['cursor','more','through','generation','snapshot','rows']);
      if (data['generation'] != stamp.generation) _reject();
      final changes = <Change>[];
      for (final row in data['rows'] as List) {
        if (row is! Map<String,dynamic>) _reject();
        shape(row, {'event_id': text, 'subject': text, 'seq': positive, 'kind': text,
          'revision': positive, 'chat': text}, ['event_id','subject','seq','kind','revision']);
        // applyDelta invalidates known revocations before rejecting an unknown kind.
        changes.add(Change(row['event_id'], row['kind'], row['subject'], row['chat'] ?? '',
            row['seq'], revision: row['revision']));
      }
      return Delta(data['cursor'], data['generation'], data['through'], data['snapshot'],
          data['more'], List<Change>.unmodifiable(changes));
    }
    if (op == 'retentionPolicy') {
      shape(data, {'event_id': text, 'revision': positive, 'effective_from': positive},
        ['event_id','revision','effective_from']);
      return const <String,Object>{'committed': true};
    }
    final mutation = op == 'editMessage' || op == 'messageAction' || op == 'removeMessage';
    if (op == 'sendMessage' || op == 'messageReceipt' || mutation) {
      shape(data, {'message_id': text, 'event_id': text, 'seq': positive, 'revision': mutation ? positive : revision,
        'sent_at': text, 'expires_at': text}, ['message_id','event_id','seq','revision','sent_at']);
      if (op == 'messageReceipt' || mutation) {
        if (data['message_id'] != resource) _reject();
        return true;
      }
    } else if (op == 'resolveContact') {
      shape(data, {'profile_ref': text,'name': text,'username': text,'phone': text,'bio': text,
        'avatar': text,'online': flag,'last_seen': text,'qr': text}, ['profile_ref','name']);
      if (data.containsKey('username') && !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(data['username'])) _reject();
    } else {
      final next = ChatSession.m2WriteRevision(data);
      if (next == null || !revision(next)) _reject();
      if (op == 'saveDraft') return next;
    }
    return Map<String, Object>.unmodifiable(data);
  }

  Future<T> execute<T>(String op, Map<String,Object> fields, String? key) async {
    int? refusal;
    ProtectedSend? send;
    try {
      final (method, template) = routes[op]!;
      final getOnly = method == 'GET';
      if (!owns() || _closed || (getOnly || _object(op) || op == 'listMedia') != (key == null) || key == '') _reject();
      final values = <String,Object>{
        for (final k in (fields.keys.toList()..sort()))
          k: fields[k] is List ? List<Object>.unmodifiable(fields[k] as List) : fields[k]!,
      };
      String? resource;
      if (template.contains('{id}')) {
        final value = values.remove('id');
        if (value is! String || value.isEmpty || value == '.' || value == '..' ||
            value.contains('/') || value.contains('\\') || value.contains('%') ||
            RegExp(r'[\x00-\x1f\x7f]').hasMatch(value)) _reject();
        resource = value;
      }
      _input(op, values, key);
      if (op == 'reserveSpace') {
        values['size'] = values.remove('bytes')!;
        values['request_id'] = key!;
      }
      if (op == 'removeMessage') {
        if (resource == null || !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(resource) ||
            (values['revision'] as int) >= 9007199254740991) _reject();
      }
      if (op == 'retentionPolicy') {
        values['duration'] = values.remove('amount')!;
        values['policy_version'] = values.remove('revision')!;
      }
      final origin = Uri.parse(const String.fromEnvironment('ULTRATEL_API'));
      final uri = origin.replace(pathSegments: [for (final segment in template.substring(1).split('/'))
        segment == '{id}' ? resource! : segment], queryParameters: getOnly
          ? values.map((k,v) => MapEntry(k, v.toString())) : null);
      final body = getOnly ? null : jsonEncode(values);
      if (_closed || !owns()) _reject();
      final SessionProof? ticket;
      if (op == 'sendMessage') {
        if (body == null || key == null) _reject();
        send = store.bindSend(stamp, method, uri, body, key);
        if (send == null || send.key != key || send.method != method ||
            send.uri.toString() != uri.toString() || send.body != body ||
            _closed || !owns()) _reject();
        ticket = send.proof;
      } else {
        ticket = store.proofFor(stamp, method, uri, body, key);
      }
      final SessionProof checked = ticket ?? _reject();
      if (!identical(checked.stamp, stamp) || checked.origin.toString() != origin.toString()) _reject();
      bool valid() => !_closed && owns() && checked.current() && owns() && !_closed;
      if (!valid()) _reject();
      final reply = await exchangeM2(uri, method, body, key, checked.bearer, checked.proof, valid,
          (stop) { if (_closed) { stop(); } else { _cancel = stop; } })
          .timeout(const Duration(seconds: 18));
      final data = reply.json;
      if (!valid() || data is! Map<String,dynamic>) _reject();
      final Object value;
      if (reply.status == 200) {
        value = _decode(op, data, resource);
        if (op == 'removeMessage' && data['revision'] != (values['revision'] as int) + 1) _reject();
      } else if (op == 'reserveSpace' && reply.status == 422) {
        shape(data, {'code': (v) => v == 'SAVED_CLEANUP_REQUIRED', 'correlation_id': text},
          ['code','correlation_id']);
        value = <String,Object>{'code':'SAVED_CLEANUP_REQUIRED'};
      } else if (op == 'retentionPolicy' && reply.status == 422) {
        shape(data, {'code': (v) => v == 'MAX_DURATION', 'correlation_id': text,
          'safe_limit': text, 'unit': const {'minute','hour','day','month','year'}.contains},
          ['code','correlation_id','safe_limit','unit']);
        final limit = data['safe_limit'] as String;
        final maximum = int.tryParse(limit, radix: 10);
        if (maximum == null || !positive(maximum) || maximum.toString() != limit) _reject();
        value = <String,Object>{'committed': false, 'maximum': maximum, 'unit': data['unit'] as String};
      } else {
        if (_object(op) || ObjectFields.operations.contains(op)) {
          shape(data, {'reason': const {'denied','invalid','stale','insufficient','hold','unavailable'}.contains}, ['reason']);
          _reject();
        }
        shape(data, {'code': text, 'correlation_id': text, 'retry_after': text, 'safe_limit': text,
          'unit': {'off','minute','hour','day','month','year'}.contains}, ['code','correlation_id']);
        if (send != null && const {401,403,404,422,429}.contains(reply.status)) {
          if (!valid()) _reject();
          final recorded = send.recordRefusal(reply.status);
          if (!valid() || !recorded) _reject();
          refusal = reply.status;
        }
        _reject();
      }
      if (!valid() || value is! T) {
        if (value is SealedBlock) value.clear();
        _reject();
      }
      if (send != null) {
        if (value is! Map<String, Object> || !valid()) _reject();
        final recorded = send.recordReceipt(value);
        if (!valid() || !recorded) _reject();
      }
      return value as T;
    } catch (_) {
      if (refusal != null) throw SendRefusal(refusal);
      throw StateError('unconfirmed operation');
    } finally {
      try { send?.release(); } catch (_) {}
      close();
    }
  }
}
