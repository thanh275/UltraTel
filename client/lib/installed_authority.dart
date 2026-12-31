import 'catalog_guard.dart';
import 'identity/entry_claims.dart';
import 'identity/entry_strings.dart' show requireEntryVocabulary;
import 'installed.dart';
import 'installed_release.dart' show MobileOptions, ReleasePins;
import 'shell/policy.dart' show compareBuild;

/// Signed, in-process installation. Re-reading verifies the installed code,
/// release key, whole immutable configuration and any Firebase options.
/// A renewed installation has a new canonical image and deployment identity.
final class InstalledImage {
  const InstalledImage({
    required this.installation,
    required this.id,
    required this.platform,
    required this.environment,
    required this.origin,
    required this.mobile,
    required this.notBefore,
    required this.expires,
    required this.vocabulary,
  });
  final Object installation;
  final String id, platform, environment;
  final Uri origin;
  final MobileOptions? mobile;
  final DateTime notBefore, expires;
  final EntryVocabulary vocabulary;
  bool get handset => platform == 'AN' || platform == 'IP';
  bool get personal => handset || platform == 'PA' || platform == 'TA';
}

typedef ReleaseRead = ({InstalledImage image, DateTime utc});
typedef CatalogSeal = ({Object seal, CatalogReceipt receipt});

/// No public bootstrap, OS channel or app argument can supply these proofs.
/// Each read independently authenticates the signed data and secure time.
/// compareFloor atomically rechecks full signatures, validity, installation,
/// previous seal and monotonic revision before installing the exact candidate.
/// A missing floor means verified first installation only. An unreadable or
/// lost floor must throw. openStore must check again at exact OS handoff and
/// prohibit redirects. Revocation is synchronous even during acquisition.
abstract interface class InstalledVerifier {
  ReleaseRead authenticate();
  CatalogSeal selected(InstalledImage image);
  CatalogSeal? floor(InstalledImage image);
  bool compareFloor(InstalledImage image, Object? expected, CatalogSeal next);
  Future<bool> openStore(InstalledImage image, Object seal, Uri address);
  void Function() observe(InstalledImage image, void Function() revoked);
  void close();
}

bool sameCatalog(CatalogReceipt a, CatalogReceipt b) =>
    a.grant == b.grant &&
    a.origin == b.origin &&
    a.origin.toString() == b.origin.toString() &&
    a.grant.address.toString() == b.grant.address.toString() &&
    a.grant.until?.isUtc == b.grant.until?.isUtc &&
    a.committedRevision == b.committedRevision &&
    a.environment == b.environment &&
    a.notBefore == b.notBefore &&
    a.expires == b.expires &&
    a.notBefore.isUtc == b.notBefore.isUtc &&
    a.expires.isUtc == b.expires.isUtc;

final class InstalledAuthority {
  InstalledAuthority(this.verifier) {
    final read = verifier.authenticate();
    image = read.image;
    _clock = read.utc;
    final i = image;
    requireEntryVocabulary(i.vocabulary);
    if (!entryId(i.id) ||
        !ReleasePins.permitsImage(
          i.platform,
          i.environment,
          i.origin,
          i.mobile,
        ) ||
        !i.notBefore.isUtc ||
        !i.expires.isUtc ||
        !read.utc.isUtc ||
        read.utc.isBefore(i.notBefore) ||
        !read.utc.isBefore(i.expires))
      _deny();
    catalog = CatalogGuard(
      platform: i.platform,
      environment: i.environment,
      origin: i.origin,
      now: now,
      authority: current,
      commit: _commit,
      read: readFloor,
      deliver: _deliver,
    );
  }
  final InstalledVerifier verifier;
  late final InstalledImage image;
  late final CatalogGuard catalog;
  late DateTime _clock;
  bool _closed = false, _failed = false, _reading = false, _mutating = false;
  bool _watched = false;
  DateTime? _trusted, _first;
  CatalogSeal? _accepted;
  void Function()? _remove;
  Never _deny() => throw StateError('Installation unavailable');

  DateTime now() {
    if (_closed || _failed || _reading) {
      _failed = true;
      _deny();
    }
    _reading = true;
    try {
      final read = verifier.authenticate();
      if (!identical(image, read.image) ||
          !ReleasePins.permitsImage(
            image.platform,
            image.environment,
            image.origin,
            image.mobile,
          ) ||
          !read.utc.isUtc ||
          read.utc.isBefore(_clock) ||
          !read.utc.isBefore(image.expires) ||
          _closed ||
          _failed)
        _deny();
      return _clock = read.utc;
    } catch (_) {
      _failed = true;
      _deny();
    } finally {
      _reading = false;
    }
  }

  bool current() {
    try {
      now();
      return !_closed && !_failed;
    } catch (_) {
      return false;
    }
  }

  bool pinned(CatalogGuard candidate, MobileOptions? mobile) =>
      identical(candidate, catalog) &&
      mobile?.project == image.mobile?.project &&
      mobile?.appId == image.mobile?.appId &&
      identical(mobile?.options, image.mobile?.options) &&
      current();

  void _validate(CatalogReceipt r, {bool historical = false}) {
    final g = r.grant, address = g.address;
    final clock = now();
    final none = g.maintenance == 'none';
    if (r.origin.toString() != image.origin.toString() ||
        r.environment != image.environment ||
        g.platform != image.platform ||
        g.build != '0.5.0+5' ||
        !entryNumber(g.revision) ||
        g.revision != r.committedRevision ||
        !r.notBefore.isUtc ||
        !r.expires.isUtc ||
        !r.trustedNow.isUtc ||
        r.trustedNow.isBefore(r.notBefore) ||
        !r.notBefore.isBefore(r.expires) ||
        !historical && !r.trustedNow.isBefore(r.expires) ||
        r.trustedNow.isAfter(clock) ||
        !historical && !clock.isBefore(r.expires) ||
        compareBuild(g.latest, g.minimum) < 0 ||
        g.mandatory != (compareBuild('0.5.0', g.minimum) < 0) ||
        g.update != (compareBuild('0.5.0', g.latest) < 0) ||
        !const {
          'public',
          'invitation',
          'approval',
          'closed',
        }.contains(g.registration) ||
        !const {
          'none',
          'login',
          'registration',
          'all',
        }.contains(g.maintenance) ||
        none != (g.until == null) ||
        g.until?.isUtc == false ||
        g.notesVi.isEmpty ||
        g.notesEn.isEmpty ||
        none != g.messageVi.isEmpty ||
        none != g.messageEn.isEmpty ||
        address.scheme != 'https' ||
        address.host.isEmpty ||
        address.port != 443 ||
        address.authority.contains('@') ||
        address.userInfo.isNotEmpty ||
        address.hasFragment ||
        address.hasQuery ||
        address.toString().contains('\\') ||
        !const String.fromEnvironment('ULTRATEL_RELEASE_HOSTS')
            .split(',')
            .contains(address.host) ||
        address.normalizePath().toString() != address.toString() ||
        address.pathSegments.any(
          (s) =>
              s == '.' ||
              s == '..' ||
              s.contains('/') ||
              s.contains('\\') ||
              RegExp(r'%(?:2e|2f|5c|25)', caseSensitive: false).hasMatch(s),
        ))
      _deny();
  }

  void _advance(CatalogSeal? previous, CatalogSeal selected) {
    if (previous == null) return;
    final a = previous.receipt, b = selected.receipt;
    if (b.committedRevision < a.committedRevision ||
        a.committedRevision == b.committedRevision && !sameCatalog(a, b))
      _deny();
  }

  CatalogReceipt _commit() {
    if (_mutating || !current()) _deny();
    _mutating = true;
    try {
      final old = verifier.floor(image);
      if (old != null) _validate(old.receipt, historical: true);
      if (_accepted != null) {
        if (old == null) _deny();
        _advance(_accepted, old);
      }
      final next = verifier.selected(image);
      _validate(next.receipt);
      _advance(old, next);
      _advance(_accepted, next);
      if (!current() ||
          !verifier.compareFloor(image, old?.seal, next) ||
          !current())
        _deny();
      final durable = verifier.floor(image);
      if (durable == null ||
          !identical(durable.seal, next.seal) ||
          !sameCatalog(durable.receipt, next.receipt) ||
          durable.receipt.trustedNow.isBefore(next.receipt.trustedNow))
        _deny();
      _validate(durable.receipt);
      if (_trusted != null && durable.receipt.trustedNow.isBefore(_trusted!))
        _deny();
      _trusted = durable.receipt.trustedNow;
      if (_accepted?.receipt.committedRevision !=
          durable.receipt.committedRevision) {
        _first = durable.receipt.trustedNow;
      }
      _accepted = durable;
      return durable.receipt;
    } catch (_) {
      _failed = true;
      _deny();
    } finally {
      _mutating = false;
    }
  }

  CatalogReceipt readFloor() {
    final pin = _accepted;
    if (pin == null || _mutating || !current()) _deny();
    _mutating = true;
    try {
      final durable = verifier.floor(image);
      if (durable == null ||
          !identical(durable.seal, pin.seal) ||
          !sameCatalog(pin.receipt, durable.receipt) ||
          durable.receipt.trustedNow.isBefore(_trusted!))
        _deny();
      _validate(durable.receipt);
      _trusted = durable.receipt.trustedNow;
      return durable.receipt;
    } catch (_) {
      _failed = true;
      _deny();
    } finally {
      _mutating = false;
    }
  }

  bool authorizes(CatalogReceipt expected) {
    final floor = readFloor();
    return sameCatalog(expected, floor) &&
        expected.trustedNow.isUtc &&
        !expected.trustedNow.isBefore(expected.notBefore) &&
        _first != null &&
        !expected.trustedNow.isBefore(_first!) &&
        !expected.trustedNow.isAfter(floor.trustedNow) &&
        current();
  }

  Future<bool> _deliver(CatalogReceipt receipt, String url) async {
    if (!receipt.grant.update ||
        url != receipt.grant.address.toString() ||
        !authorizes(receipt))
      return false;
    final pin = _accepted!;
    return await verifier.openStore(image, pin.seal, receipt.grant.address) &&
        identical(pin, _accepted) &&
        authorizes(receipt);
  }

  void Function() observe(void Function() revoked) {
    if (_watched || _closed || _failed) _deny();
    _watched = true;
    var ended = false;
    void Function()? pending;
    try {
      if (!current()) _deny();
      final remove = verifier.observe(image, () {
        if (_closed || ended) return;
        ended = true;
        _failed = true;
        revoked();
      });
      pending = remove;
      if (_closed ||
          _failed ||
          ended ||
          !current() ||
          _closed ||
          _failed ||
          ended)
        _deny();
      _remove = remove;
      pending = null;
      return () {
        if (!identical(remove, _remove)) return;
        ended = true;
        _remove = null;
        try {
          remove();
        } catch (_) {
          _failed = true;
          rethrow;
        }
      };
    } catch (_) {
      ended = true;
      _failed = true;
      try {
        pending?.call();
      } finally {
        _deny();
      }
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final detach = _remove;
    _remove = null;
    try {
      detach?.call();
    } finally {
      try {
        catalog.close();
      } finally {
        verifier.close();
      }
    }
  }
}
