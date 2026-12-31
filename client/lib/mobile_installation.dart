import 'installed.dart';
import 'mobile_bootstrap.dart' show launchInstalledMobile;
import 'runtime.dart' show Components;

// Only the protected, compiled IP/AN host can supply these capabilities.
// No widget, public response, URL or platform message is a trust anchor.
abstract interface class ProtectedMobileHost {
  String get platform;
  String get environment;
  Uri get origin;

  // On each call, verify the signed catalog, commit its durable floor and
  // synchronously reread that floor and trusted UTC as one coherent snapshot.
  CatalogReceipt? verifyCommitAndReadBack();

  // Recheck at transfer, own failed acquisitions, issue fresh components,
  // authenticate events and signal ended synchronously on terminal close.
  Components bindFresh(
    CatalogReceipt fresh,
    void Function(ControlEvent) emit,
    void Function() ended,
  );

  // Revalidate at the OS boundary. Exact approved URL only, no redirects,
  // credentials, session data or alternate dispatch.
  Future<bool> deliverExact(CatalogReceipt fresh);
}

bool _sameReceipt(CatalogReceipt a, CatalogReceipt b) =>
    a.grant == b.grant &&
    a.grant.address.toString() == b.grant.address.toString() &&
    a.origin == b.origin &&
    a.origin.toString() == b.origin.toString() &&
    a.environment == b.environment &&
    a.committedRevision == b.committedRevision &&
    a.notBefore == b.notBefore &&
    a.expires == b.expires;

// Bootstrap owns the platform checks, guarded binding and one-shot fallback.
// This is a caller, not the OS entry or an implementation of the protected host.
void enterProtectedMobile(ProtectedMobileHost? host) {
  launchInstalledMobile(() {
    if (host == null) return null;
    final platform = host.platform;
    final environment = host.environment;
    final origin = host.origin;
    if (!const {'IP', 'AN'}.contains(platform) || environment.isEmpty) {
      return null;
    }

    DateTime? lastUtc;
    var floor = 0;
    var reading = false;
    var interrupted = false;

    CatalogReceipt? read([CatalogReceipt? expected]) {
      if (reading) {
        interrupted = true;
        return null;
      }
      reading = true;
      interrupted = false;
      try {
        final r = host.verifyCommitAndReadBack();
        if (r == null) return null;
        // Preserve observed watermarks even if the handoff is rejected.
        final now = r.trustedNow;
        final previous = lastUtc;
        if (r.committedRevision > floor) floor = r.committedRevision;
        if (!now.isUtc || (previous != null && now.isBefore(previous))) {
          return null;
        }
        lastUtc = now;
        final g = r.grant;
        if (r.environment != environment ||
            r.origin != origin ||
            r.origin.toString() != origin.toString() ||
            g.platform != platform ||
            g.build != '0.5.0+5' ||
            g.revision <= 0 ||
            g.revision > 9007199254740991 ||
            g.revision != r.committedRevision ||
            r.committedRevision != floor ||
            !r.notBefore.isUtc ||
            !r.expires.isUtc ||
            now.isBefore(r.notBefore) ||
            !now.isBefore(r.expires)) {
          return null;
        }
        if (expected != null &&
            (!_sameReceipt(r, expected) || now.isBefore(expected.trustedNow))) {
          return null;
        }
        return interrupted ? null : r;
      } catch (_) {
        return null;
      } finally {
        reading = false;
      }
    }

    return Installation(
      platform: platform,
      environment: environment,
      origin: origin,
      verified: () => read(),
      bind: (receipt, emit, ended) {
        final fresh = read(receipt);
        if (fresh == null ||
            fresh.grant.mandatory ||
            fresh.grant.maintenance == 'all') {
          throw StateError('binding unavailable');
        }
        return host.bindFresh(fresh, emit, ended);
      },
      deliver: (receipt) async {
        final fresh = read(receipt);
        if (fresh == null || !fresh.grant.update) return false;
        try {
          final opened = await host.deliverExact(fresh);
          return opened && read(fresh) != null;
        } catch (_) {
          return false;
        }
      },
    );
  });
}
