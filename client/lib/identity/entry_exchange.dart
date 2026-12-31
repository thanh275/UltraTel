import '../shell/native.dart' if (dart.library.js_interop) '../shell/web.dart' as host;
import 'entry_check.dart';
import 'entry_encode.dart';
import 'entry_decode.dart';
import 'entry_sign.dart';
import 'entry_json.dart';

final class EntryExchange {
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

  Future<Map<String, Object>> run(
    String op, String key, Map<String, Object> fields,
    EntrySigner sign, bool Function() current,
  ) async {
    if (_used || _closed) throw const FormatException();
    _used = true;
    try {
      bool owned() => !_closed && current() && !_closed;
      if (!owned()) throw const FormatException();
      fields = Map<String, Object>.unmodifiable(fields);
      if (!owned()) throw const FormatException();
      final body = encodeEntry(op, key, fields);
      final path = entryPaths[op];
      const api = String.fromEnvironment('ULTRATEL_API');
      final origin = Uri.parse(api);
      if (path == null || origin.scheme != 'https' || origin.host.isEmpty ||
          origin.hasPort || api.contains('@') || origin.hasQuery ||
          origin.hasFragment ||
          (api != origin.origin && api != '${origin.origin}/')) {
        throw const FormatException();
      }
      final uri = origin.replace(path: path);
      if (!owned()) throw const FormatException();
      final proof = sign(op, uri, body, key);
      if (!owned() || proof == null) throw const FormatException();
      bool live() => owned() && proof.current() && owned();
      void onCancel(void Function() stop) {
        if (_closed) {
          stop();
          return;
        }
        _cancel = stop;
        if (!live()) close();
      }
      Never timeout() {
        close();
        throw const FormatException();
      }

      if (!live()) throw const FormatException();
      final headers = entryHeaders(op, key, fields.containsKey('flow_id'), proof);
      if (!live()) throw const FormatException();
      final response = await host.privateExchange(
        op == 'changeIdentity' ? 'PATCH' : 'POST', uri, headers, body, live, onCancel,
      ).timeout(const Duration(seconds: 18), onTimeout: timeout);
      if (!live() || response.status != 200) throw const FormatException();
      final json = readEntryJson(response.text);
      if (!live()) throw const FormatException();
      final result = decodeEntry(op, json);
      checkEntryStep(op, fields, result);
      if (!live()) throw const FormatException();
      return result;
    } catch (_) {
      throw const FormatException();
    } finally {
      close();
    }
  }
}
