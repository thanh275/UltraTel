import 'dart:convert';

import 'native.dart' if (dart.library.js_interop) 'web.dart' as host;

export 'object_fields.dart' show ObjectFields;

// Q119: compare decimal components, never sort releases as text.
int compareBuild(String x, String y) {
  List<int> parse(String raw) {
    if (!RegExp(r'^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$')
        .hasMatch(raw))
      throw const FormatException();
    return raw.split('.').map(int.parse).toList();
  }

  final a = parse(x), b = parse(y);
  for (var i = 0; i < 3; i++) {
    if (a[i] != b[i]) return a[i].compareTo(b[i]);
  }
  return 0;
}

final class PublicPolicy {
  final int revision;
  final String minimum, latest;
  final bool mandatory, update;
  final String registration, maintenance;
  final Map<String, String> notes, message;
  final DateTime? until;
  final Uri download;
  PublicPolicy._(
    this.revision,
    this.minimum,
    this.latest,
    this.mandatory,
    this.update,
    this.registration,
    this.maintenance,
    this.notes,
    this.message,
    this.until,
    this.download,
  );
  bool get stopAll => maintenance == 'all';
  bool get stopLogin => stopAll || maintenance == 'login';
  bool get stopSignup =>
      stopAll || maintenance == 'registration' || registration == 'closed';
  static Future<PublicPolicy> fetch(
    String platform,
    int floor, {
    required String build,
  }) async {
    const base = String.fromEnvironment('ULTRATEL_API');
    const stores = String.fromEnvironment('ULTRATEL_RELEASE_HOSTS');
    final endpoint = Uri.parse(base);
    if (!{'IP', 'PA', 'AN', 'TA', 'MC', 'WN', 'WB'}.contains(platform) ||
        endpoint.scheme != 'https' ||
        endpoint.port != 443 ||
        endpoint.authority.contains('@') ||
        endpoint.toString() != base ||
        endpoint.userInfo.isNotEmpty ||
        endpoint.host.isEmpty ||
        !{'', '/'}.contains(endpoint.path) ||
        endpoint.hasQuery ||
        endpoint.hasFragment)
      throw const FormatException();
    final url = endpoint.replace(
      path: '/v1/public-policy',
      queryParameters: {'platform': platform},
    );
    final raw = await host.readPublic(url).timeout(const Duration(seconds: 8));
    if (raw.length > 32768) throw const FormatException();
    final map = jsonDecode(raw) as Map<String, dynamic>;
    const keys = {
      'revision',
      'platform',
      'latest',
      'minimum',
      'url',
      'notes',
      'registration',
      'maintenance',
      'message',
      'until',
    };
    if (map.length != keys.length || !keys.every(map.containsKey))
      throw const FormatException();
    final rev = map['revision'] as int;
    final latest = map['latest'] as String, minimum = map['minimum'] as String;
    final link = map['url'] as String;
    if (!link.startsWith('https://') ||
        link.contains('\\') ||
        link.trim() != link ||
        utf8.encode(link).length > 2048 ||
        link.contains(RegExp(r'[\x00-\x20\x7F]')))
      throw const FormatException();
    final address = Uri.parse(link);
    if (address.toString() != link ||
        address.pathSegments.any(
          (s) =>
              s == '.' ||
              s == '..' ||
              s.contains(RegExp(r'[?#/\\\x00-\x1f\x7f]')),
        ) ||
        address.hasQuery ||
        address.hasFragment ||
        address.authority.contains('@') ||
        rev > 9007199254740991)
      throw const FormatException();
    final reg = map['registration'] as String,
        maint = map['maintenance'] as String;
    final when = map['until'] as String;
    if ((maint == 'none') != when.isEmpty) throw const FormatException();
    if (when.isNotEmpty) {
      final m = RegExp(
        r'^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$',
      ).firstMatch(when);
      if (m == null ||
          DateTime.utc(
                int.parse(m[1]!),
                int.parse(m[2]!),
                int.parse(m[3]!),
              ).day !=
              int.parse(m[3]!))
        throw const FormatException();
    }
    final until = when.isEmpty ? null : DateTime.parse(when);
    if (map['platform'] != platform ||
        rev < 1 ||
        rev < floor ||
        compareBuild(latest, minimum) < 0 ||
        !{'public', 'invitation', 'approval', 'closed'}.contains(reg) ||
        !{'all', 'none', 'login', 'registration'}.contains(maint) ||
        address.scheme != 'https' ||
        address.userInfo.isNotEmpty ||
        address.host.isEmpty ||
        address.port != 443 ||
        !stores.split(',').contains(address.host) ||
        maint != 'none' && (until == null || !until.isUtc))
      throw const FormatException();
    Map<String, String> localized(String key, bool required) {
      final data = map[key] as Map<String, dynamic>;
      if (data.length != 2) throw const FormatException();
      final pair = {
        for (final lang in ['vi', 'en']) lang: data[lang] as String,
      };
      for (final s in pair.values) {
        if (required == s.isEmpty ||
            s.trim() != s ||
            utf8.encode(s).length > 2048 ||
            RegExp(r'[\p{Cc}\p{Cf}]', unicode: true).hasMatch(s))
          throw const FormatException();
      }
      return Map.unmodifiable(pair);
    }

    final newer = compareBuild(build, latest) < 0;
    return PublicPolicy._(
      rev,
      minimum,
      latest,
      compareBuild(build, minimum) < 0,
      newer,
      reg,
      maint,
      localized('notes', true),
      localized('message', maint != 'none'),
      until,
      address,
    );
  }
}

// Only an exact compiled API origin is eligible, not an address in a response.
Future<({int status, Object? json})> exchangeM2(
  Uri url, String method, String? data, String? operationId,
  String bearer, String proof, bool Function() live,
  void Function(void Function()) onCancel,
) async {
  final origin = Uri.parse(const String.fromEnvironment('ULTRATEL_API'));
  bool header(String value) => value.isNotEmpty && value.length <= 8192 &&
      value.codeUnits.every((v) => v >= 33 && v <= 126);
  final objectRead = method == 'POST' && !url.hasQuery &&
      const {'/v1/objects/read', '/v1/objects/block', '/v1/objects/library',
          '/v1/calls/state', '/v1/calls/history',
          '/v1/groups/preview', '/v1/quota/usage'}.contains(url.path);
  if (origin.scheme != 'https' || origin.host.isEmpty || origin.port != 443 ||
      origin.authority.contains('@') || origin.hasQuery || origin.hasFragment ||
      !{'', '/'}.contains(origin.path) || url.origin != origin.origin ||
      url.authority != origin.authority || url.hasFragment || !url.path.startsWith('/v1/') ||
      !header(bearer) || !header(proof) || operationId != null && !header(operationId) ||
      (method == 'GET') != (data == null) || (data == null || objectRead) != (operationId == null) ||
      data != null && utf8.encode(data).length > 1048576 || !live()) {
    throw const FormatException();
  }
  final reply = await host.privateExchange(method, url, <String, String>{
    'Authorization': 'Bearer $bearer', 'X-Device-Proof': proof,
    'Accept': 'application/json', 'Cache-Control': 'no-store',
    if (data != null) 'Content-Type': 'application/json',
    if (operationId != null) 'Idempotency-Key': operationId,
  }, data, live, onCancel);
  if (!live() || utf8.encode(reply.text).length > 1048576) throw const FormatException();
  return (status: reply.status, json: jsonDecode(reply.text));
}
