import 'package:firebase_core/firebase_core.dart';

import 'identity/phone_install.dart';
import 'signed_mobile.dart';
import 'signed_workspace.dart';

typedef MobileOptions = ({String project, String appId, FirebaseOptions options});

/// The trusted launcher authenticates the immutable installation, including
/// its Firebase options, on every current() check. Revocation is synchronous
/// and terminal. The caller owns close() and must call it exactly once.
abstract interface class InstalledRelease {
  String get platform;
  String get environment;
  Uri get origin;
  MobileOptions? get mobile;
  bool current();
  void Function() watch(void Function() revoked);
  MobileIssuer? get phoneIssuer;
  WorkspaceIssuer? get workspaceIssuer;
  void close();
}

final class ReleasePins {
  ReleasePins._(
    this._release,
    this.platform,
    this.environment,
    this.origin,
    this.phoneIssuer,
    this.workspaceIssuer,
    this._project,
    this._appId,
  );

  final InstalledRelease _release;
  final String platform;
  final String environment;
  final Uri origin;
  final MobileIssuer? phoneIssuer;
  final WorkspaceIssuer? workspaceIssuer;
  final String? _project;
  final String? _appId;
  final _optionsIdentity = Expando<bool>();
  bool _failed = false;
  bool _checking = false;
  bool _opened = false;

  static final _environment = RegExp(r'^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  static final _label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
  static final _tld = RegExp(r'^[a-z]{2,63}$');
  static final _number = RegExp(r'^(?:[0-9]+|0x[0-9a-f]+)$');
  static const _api = String.fromEnvironment('ULTRATEL_API');
  static const _iosAppId = String.fromEnvironment('ULTRATEL_IOS_APP_ID');
  static const _androidAppId = String.fromEnvironment('ULTRATEL_ANDROID_APP_ID');
  static final _mobileAppId = RegExp(r'^1:([1-9][0-9]*):(android|ios):[0-9a-f]+$');

  static bool _validOrigin(Uri value) {
    final host = value.host;
    if (host.length > 253) return false;
    final labels = host.split('.');
    return value.scheme == 'https' &&
        value.hasAuthority &&
        value.port == 443 &&
        value.userInfo.isEmpty &&
        !value.authority.contains('@') &&
        !value.hasQuery &&
        !value.hasFragment &&
        (value.path.isEmpty || value.path == '/') &&
        labels.length >= 2 &&
        _tld.hasMatch(labels.last) &&
        labels.every((label) =>
            _label.hasMatch(label) &&
            !label.startsWith('xn--') &&
            !_number.hasMatch(label)) &&
        value.toString() == 'https://$host${value.path}' &&
        value.toString() == _api;
  }

  // Validate a signed image before creating any platform issuer. The
  // acquired release must still satisfy the instance and lifetime checks.
  static bool permitsImage(
    String platform,
    String environment,
    Uri origin,
    MobileOptions? mobile,
  ) {
    if (!_environment.hasMatch(environment) || !_validOrigin(origin)) {
      return false;
    }
    final ios = platform == 'IP' || platform == 'PA';
    final android = platform == 'AN' || platform == 'TA';
    if (!ios && !android) {
      return const {'MC', 'WN', 'WB'}.contains(platform) && mobile == null;
    }
    final expected = ios ? _iosAppId : _androidAppId;
    final match = _mobileAppId.firstMatch(expected);
    return mobile != null &&
        match != null &&
        match.group(2) == (ios ? 'ios' : 'android') &&
        mobile.project == 'ultratel-app' &&
        mobile.appId == expected &&
        mobile.options.projectId == mobile.project &&
        mobile.options.appId == expected &&
        mobile.options.messagingSenderId == match.group(1) &&
        (!ios || mobile.options.iosBundleId == 'app.ultratel.client');
  }

  static T _read<T>(InstalledRelease release, T Function() getter) {
    if (!release.current()) throw StateError('Release unavailable');
    final value = getter();
    if (!release.current()) throw StateError('Release unavailable');
    return value;
  }

  factory ReleasePins(InstalledRelease release, String actualPlatform) {
    try {
      final platform = _read(release, () => release.platform);
      final phone = platform == 'IP' || platform == 'AN';
      final tablet = platform == 'PA' || platform == 'TA';
      if (platform != actualPlatform ||
          (!phone && !tablet && !const {'MC', 'WN', 'WB'}.contains(platform))) {
        throw StateError('Release unavailable');
      }
      final environment = _read(release, () => release.environment);
      final origin = _read(release, () => release.origin);
      if (!_environment.hasMatch(environment) || !_validOrigin(origin)) {
        throw StateError('Release unavailable');
      }
      final phoneIssuer = _read(release, () => release.phoneIssuer);
      final workspaceIssuer = _read(release, () => release.workspaceIssuer);
      final mobile = _read(release, () => release.mobile);
      if (phone != (phoneIssuer != null) ||
          phone == (workspaceIssuer != null) ||
          (phone || tablet) != (mobile != null) ||
          (mobile != null &&
              (mobile.project != 'ultratel-app' || mobile.appId.trim().isEmpty))) {
        throw StateError('Release unavailable');
      }
      final pins = ReleasePins._(
        release,
        platform,
        environment,
        Uri.parse(_api),
        phoneIssuer,
        workspaceIssuer,
        mobile?.project,
        mobile?.appId,
      );
      if (mobile != null) {
        pins._optionsIdentity[mobile.options] = true;
        if (!pins._matchesMobile(mobile)) throw StateError('Release unavailable');
      }
      if (!pins.current()) throw StateError('Release unavailable');
      return pins;
    } catch (_) {
      throw StateError('Release unavailable');
    }
  }

  bool _matchesMobile(MobileOptions? mobile) {
    if (mobile == null) return _project == null && _appId == null;
    final ios = platform == 'IP' || platform == 'PA';
    if (!ios && platform != 'AN' && platform != 'TA') return false;
    final expected = ios ? _iosAppId : _androidAppId;
    final match = _mobileAppId.firstMatch(expected);
    return match != null &&
        match.group(2) == (ios ? 'ios' : 'android') &&
        mobile.project == 'ultratel-app' &&
        mobile.project == _project &&
        mobile.appId == expected &&
        mobile.appId == _appId &&
        _optionsIdentity[mobile.options] == true &&
        _read(_release, () => mobile.options.projectId) == _project &&
        _read(_release, () => mobile.options.appId) == expected &&
        _read(_release, () => mobile.options.messagingSenderId) == match.group(1) &&
        (!ios ||
            _read(_release, () => mobile.options.iosBundleId) ==
                'app.ultratel.client') &&
        _release.current();
  }

  bool _matches() {
    final release = _release;
    final phone = phoneIssuer;
    final workspace = workspaceIssuer;
    return _read(release, () => release.platform) == platform &&
        _read(release, () => release.environment) == environment &&
        _validOrigin(_read(release, () => release.origin)) &&
        identical(_read(release, () => release.phoneIssuer), phone) &&
        identical(_read(release, () => release.workspaceIssuer), workspace) &&
        (phone == null ||
            (_read(release, () => phone.platform) == platform &&
                _read(release, () => phone.environment) == environment &&
                _validOrigin(_read(release, () => phone.origin)))) &&
        (workspace == null ||
            (_read(release, () => workspace.platform) == platform &&
                _read(release, () => workspace.environment) == environment &&
                _validOrigin(_read(release, () => workspace.origin)))) &&
        _matchesMobile(_read(release, () => release.mobile)) &&
        release.current();
  }

  bool current() {
    if (_failed || _checking) {
      _failed = true;
      return false;
    }
    _checking = true;
    try {
      if (!_matches()) _failed = true;
    } catch (_) {
      _failed = true;
    } finally {
      _checking = false;
    }
    return !_failed;
  }

  Future<PhoneInstallation?> openPhone() async {
    if (!current()) throw StateError('Release unavailable');
    if (_project == null) return null;
    if (_opened) throw StateError('Installation unavailable');
    _opened = true;
    PhoneInstallation? acquired;
    try {
      final mobile = _read(_release, () => _release.mobile);
      if (mobile == null || !_matchesMobile(mobile) || !current()) {
        throw StateError('Installation unavailable');
      }
      acquired = await PhoneInstallation.open(
        platform: platform,
        environment: environment,
        project: mobile.project,
        appId: mobile.appId,
        options: mobile.options,
        current: current,
        watch: _release.watch,
      );
      if (!current() || !acquired.firebase.live || !current()) {
        throw StateError('Installation unavailable');
      }
      return acquired;
    } catch (_) {
      _failed = true;
      acquired?.close();
      throw StateError('Installation unavailable');
    }
  }
}
