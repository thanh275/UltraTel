import 'dart:convert';

import '../shell/native.dart' if (dart.library.js_interop) '../shell/web.dart' as host;
import '../shell/policy.dart' show compareBuild;
import 'controller.dart' show Bootstrap;

Future<Bootstrap> readEntryPolicy(
  String platform,
  String build,
  String locale,
  Bootstrap local,
  bool Function() current,
) async {
  try {
    const base = String.fromEnvironment('ULTRATEL_API');
    final endpoint = Uri.parse(base);
    if (!{'IP', 'PA', 'AN', 'TA', 'MC', 'WN', 'WB'}.contains(platform) ||
        !RegExp(r'^[A-Za-z0-9-]{1,64}$').hasMatch(locale) ||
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
    compareBuild(build, build);
    final url = endpoint.replace(
      path: '/v1/bootstrap',
      queryParameters: {'build': build, 'locale': locale, 'platform': platform},
    );
    if (!current()) throw const FormatException();
    final raw = await host.readPublic(url).timeout(const Duration(seconds: 8));
    if (!current() ||
        raw.length > 32768 ||
        utf8.encode(raw).length > 32768 ||
        raw.contains('\\') ||
        ':'.allMatches(raw).length != 5)
      throw const FormatException();
    final map = jsonDecode(raw) as Map<String, dynamic>;
    const keys = {
      'min_version',
      'policy',
      'maintenance',
      'stop_login',
      'stop_registration',
    };
    if (map.length != keys.length || !map.keys.every(keys.contains))
      throw const FormatException();
    final minimum = map['min_version'] as String;
    final policy = map['policy'] as String;
    final maintenance = map['maintenance'] as bool;
    final stopLogin = map['stop_login'] as bool;
    final stopRegistration = map['stop_registration'] as bool;
    if (!{'public', 'invitation', 'approval', 'closed'}.contains(policy))
      throw const FormatException();
    final upgrade = compareBuild(build, minimum) < 0;
    final stopAll = local.stopAll || maintenance;
    return Bootstrap(
      local.requiredUpgrade || upgrade,
      stopAll,
      local.stopLogin || stopAll || stopLogin,
      local.stopRegistration || stopAll || stopRegistration || policy == 'closed',
    );
  } catch (_) {
    throw const FormatException();
  }
}
