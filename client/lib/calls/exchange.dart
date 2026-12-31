import 'dart:async';
import 'dart:convert';

import '../shell/native.dart' if (dart.library.js_interop) '../shell/web.dart' as host;
import '../shell/policy.dart' show exchangeM2;
import 'call_request.dart';
import 'call_result.dart';

typedef CallEvidence = ({String credential, String device, bool Function() current});
typedef CallSigner = CallEvidence? Function(String mode, Uri url, String body, String? key);

final class CallExchange {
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
    String op, Map<String, Object> fields, String? key, CallSigner sign,
  ) async {
    if (_used || _closed) throw const FormatException();
    _used = true;
    try {
      final encoded = encodeCallRequest(op, fields, key);
      const api = String.fromEnvironment('ULTRATEL_API');
      final origin = Uri.parse(api);
      if (origin.scheme != 'https' || origin.host.isEmpty || origin.port != 443 ||
          api.contains('@') || origin.hasQuery || origin.hasFragment ||
          (api != origin.origin && api != '${origin.origin}/') || _closed) {
        throw const FormatException();
      }
      final uri = origin.replace(path: encoded.path);
      final mode = encoded.proof;
      if (mode != 'session' && ((mode != 'leg' && mode != 'ring') || key == null)) {
        throw const FormatException();
      }
      final evidence = sign(mode, uri, encoded.body, key);
      bool header(String value) => value.isNotEmpty && value.length <= 8192 &&
          value.codeUnits.every((c) => c >= 33 && c <= 126 && c != 44);
      if (_closed || evidence == null || !header(evidence.credential) ||
          !header(evidence.device)) {
        throw const FormatException();
      }
      bool live() => !_closed && evidence.current() && !_closed;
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

      const limit = Duration(seconds: 18);
      final Object? reply;
      if (mode == 'session') {
        if (!live()) throw const FormatException();
        final response = await exchangeM2(
          uri, 'POST', encoded.body, key, evidence.credential, evidence.device,
          live, onCancel,
        ).timeout(limit, onTimeout: timeout);
        if (!live() || response.status != 200) throw const FormatException();
        reply = response.json;
      } else {
        final headers = <String, String>{
          'Content-Type': 'application/json',
          'X-Device-Proof': evidence.device,
          'Idempotency-Key': key!,
          (mode == 'leg' ? 'X-Call-Leg' : 'X-Ring-Proof'): evidence.credential,
        };
        if (!live()) throw const FormatException();
        final response = await host.privateExchange(
          'POST', uri, headers, encoded.body, live, onCancel,
        ).timeout(limit, onTimeout: timeout);
        if (!live() || response.status != 200 || response.text.length > 1048576 ||
            utf8.encode(response.text).length > 1048576) {
          throw const FormatException();
        }
        reply = jsonDecode(response.text);
      }
      final result = decodeCallResult(op, encoded.body, reply);
      if (!live()) throw const FormatException();
      return result;
    } catch (_) {
      throw const FormatException();
    } finally {
      close();
    }
  }
}
