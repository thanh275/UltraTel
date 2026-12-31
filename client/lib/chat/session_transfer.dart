import 'dart:async';
import 'dart:convert';

import '../access/controller.dart';
import '../runtime.dart' show ProtectedPrivateData;
import '../shell/policy.dart' show exchangeM2;

typedef SessionRequest = ({
  String operation,
  String? resource,
  Map<String, String> query,
  String? body,
  Object Function(Object? json) decode,
});

final class SessionTransfer {
  static const _routes = <String, (String, String)>{
    'updateProfile': ('PATCH', '/v1/profile'),
    'saveSettings': ('PUT', '/v1/profile/settings'),
    'setPrivacy': ('PUT', '/v1/profile/privacy'),
    'viewProfile': ('GET', '/v1/profile/{id}'),
    'officialFeed': ('GET', '/v1/alerts/official'),
    'loadInbox': ('GET', '/v1/conversations'),
    'setFlags': ('PATCH', '/v1/conversations/{id}'),
    'chatHeader': ('GET', '/v1/conversations/{id}'),
    'peekConversation': ('GET', '/v1/conversations/{id}/preview'),
    'copyMessage': ('POST', '/v1/messages/{id}/copies'),
    'clearHistory': ('POST', '/v1/conversations/{id}/clear'),
    'pageHistory': ('GET', '/v1/conversations/{id}/messages'),
    'searchHistory': ('GET', '/v1/sync/history'),
    'createGroup': ('POST', '/v1/groups/create'),
    'previewGroup': ('POST', '/v1/groups/preview'),
    'joinGroup': ('POST', '/v1/groups/join'),
    'groupAction': ('POST', '/v1/groups/change'),
    'quotaUsage': ('POST', '/v1/quota/usage'),
  };

  bool _used = false;
  bool _closed = false;
  void Function()? _cancel;

  void close() {
    if (_closed) return;
    _closed = true;
    final cancel = _cancel;
    _cancel = null;
    try {
      cancel?.call();
    } catch (_) {
      throw const FormatException();
    }
  }

  Future<Object> run(
    Stamp stamp, ProtectedPrivateData store, bool Function() owns,
    SessionRequest request, String? key,
  ) async {
    if (_used || _closed) throw const FormatException();
    _used = true;
    try {
      bool owned() => !_closed && owns() && !_closed;
      bool header(String value) => value.isNotEmpty && value.length <= 8192 &&
          value.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);
      if (!stamp.valid || !owned()) throw const FormatException();
      final op = request.operation;
      final route = _routes[op];
      if (route == null) throw const FormatException();
      final (method, template) = route;
      final resource = request.resource;
      final body = request.body;
      final get = method == 'GET';
      final keyless = get || op == 'previewGroup' || op == 'quotaUsage';
      if (template.contains('{id}') != (resource != null) ||
          resource != null && !RegExp(r'^[A-Za-z0-9_-]{1,256}$').hasMatch(resource) ||
          keyless != (key == null) ||
          key != null && (key.length > 512 || !header(key)) ||
          get != (body == null) ||
          body != null &&
              (body.isEmpty ||
                  body.length > (1 << 20) ||
                  utf8.encode(body).length > (1 << 20))) {
        throw const FormatException();
      }
      final query = Map<String, String>.of(request.query);
      if (!owned() || !get && query.isNotEmpty) throw const FormatException();
      final scalar = RegExp(r'^[A-Za-z0-9_.-]+$');
      final sorted = <String, String>{};
      for (final name in query.keys.toList()..sort()) {
        final value = query[name]!;
        if (!scalar.hasMatch(name) || !scalar.hasMatch(value)) {
          throw const FormatException();
        }
        sorted[name] = value;
      }
      const api = String.fromEnvironment('ULTRATEL_API');
      final origin = Uri.parse(api);
      if (origin.scheme != 'https' || origin.host.isEmpty || origin.port != 443 ||
          api.contains('@') || origin.hasQuery || origin.hasFragment ||
          (api != origin.origin && api != '${origin.origin}/')) {
        throw const FormatException();
      }
      final uri = origin.replace(
        path: template.replaceFirst('{id}', resource ?? ''),
        queryParameters: sorted.isEmpty ? null : sorted,
      );
      if (!owned()) throw const FormatException();
      final proof = store.proofFor(stamp, method, uri, body, key);
      if (!owned() || proof == null || !identical(proof.stamp, stamp) ||
          proof.origin.toString() != origin.toString() ||
          !header(proof.bearer) || !header(proof.proof)) {
        throw const FormatException();
      }
      bool live() => owned() && proof.current() && owned();
      void onCancel(void Function() cancel) {
        if (_closed) {
          cancel();
          return;
        }
        _cancel = cancel;
        if (!live()) close();
      }
      Never timeout() {
        close();
        throw const FormatException();
      }

      if (!live()) throw const FormatException();
      final response = await exchangeM2(
        uri, method, body, key, proof.bearer, proof.proof, live, onCancel,
      ).timeout(const Duration(seconds: 18), onTimeout: timeout);
      if (!live() || response.status != 200) throw const FormatException();
      final result = request.decode(response.json);
      if (!live()) throw const FormatException();
      return result;
    } catch (_) {
      throw const FormatException();
    } finally {
      close();
    }
  }
}
