import 'dart:js_interop';

@JS('window')
external _Target get _win;
@JS('document')
external _Target get _doc;
@JS('document.body.style')
external _Style get _style;

extension type _Style(JSObject _) implements JSObject {
  external set visibility(String value);
}

void veil(bool active) {
  _style.visibility = active ? 'hidden' : 'visible';
}

extension type _Target(JSObject _) implements JSObject {
  external bool get hidden;
  external void addEventListener(String name, JSFunction handler);
  external void removeEventListener(String name, JSFunction handler);
}

extension type _Event(JSObject _) implements JSObject {
  external JSAny? get data;
}

@JS('BroadcastChannel')
extension type _Bus._(JSObject _) implements JSObject {
  external _Bus(String name);
  external void postMessage(String signal);
  external set onmessage(JSFunction? handler);
  external void close();
}

@JS()
external JSPromise<_Response> fetch(String url, _Options options);

extension type _Response(JSObject _) implements JSObject {
  external int get status;
  external JSPromise<JSString> text();
  external _Headers get headers;
}

extension type _Headers(JSObject _) implements JSObject {
  external String? get(String key);
}

extension type _Options._(JSObject _) implements JSObject {
  external _Options({
    String credentials,
    String cache,
    String redirect,
    String referrerPolicy,
  });
}

Future<String> readPublic(Uri url) async {
  final result = await fetch(
    url.toString(),
    _Options(
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    ),
  ).toDart;
  if (result.status != 200 ||
      result.headers
              .get('Content-Type')
              ?.split(';')
              .first
              .trim()
              .toLowerCase() !=
          'application/json')
    throw const FormatException();
  return (await result.text().toDart).toDart;
}

_Bus? _bus;
int _generation = 0;
final _remove = <void Function()>[];
void bind(void Function(String, Object?) on) {
  detach();
  final generation = _generation;
  void watch(_Target t, String name, String Function() value) {
    final handler = ((JSAny? e) {
      if (generation != _generation) return;
      final next = value();
      if (next == 'obscured' || next == 'closed' || next == 'offline')
        veil(true);
      on(next, null);
    }).toJS;
    t.addEventListener(name, handler);
    _remove.add(() => t.removeEventListener(name, handler));
  }

  watch(_doc, 'visibilitychange', () => _doc.hidden ? 'obscured' : 'visible');
  watch(_win, 'pagehide', () => 'closed');
  watch(_win, 'pageshow', () => _doc.hidden ? 'obscured' : 'visible');
  watch(_win, 'offline', () => 'offline');
  watch(_win, 'online', () => 'online');
  if (_doc.hidden) {
    veil(true);
    on('obscured', null);
  }
  if (generation != _generation) return;
  try {
    _bus = _Bus('ultratel.control.1')
      ..onmessage = ((_Event e) {
        if (generation != _generation) return;
        final payload = e.data;
        if (payload != null && payload.isA<JSString>()) {
          final kind = (payload as JSString).toDart;
          if (kind == 'lock' || kind == 'logout')
            on(kind == 'lock' ? 'otherLock' : 'otherLogout', null);
        }
      }).toJS;
  } catch (_) {
    on('noBus', null);
  }
}

void detach() {
  _generation++;
  for (final f in _remove) {
    f();
  }
  _remove.clear();
  _bus?.onmessage = null;
  _bus?.close();
  _bus = null;
}

void broadcast(String event) {
  if (event == 'lock' || event == 'logout') _bus?.postMessage(event);
}

Future<T?> invoke<T>(String method, [Object? args]) async => null;

@JS('AbortController')
extension type _StopRequest._(JSObject _) implements JSObject {
  external _StopRequest();
  external JSObject get signal;
  external void abort();
}

@JS('fetch')
external JSPromise<_Response> _fetchPrivate(String url, JSObject options);

Future<({int status, String text})> privateExchange(
  String method, Uri url, Map<String, String> headers, String? body,
  bool Function() live, void Function(void Function()) onCancel,
) async {
  final abort = _StopRequest();
  var closed = false;
  void stop() {
    if (closed) return;
    closed = true;
    abort.abort();
  }
  onCancel(stop);
  try {
    final options = <String, Object>{
      'method': method, 'headers': headers, 'credentials': 'omit',
      'cache': 'no-store', 'redirect': 'error', 'referrerPolicy': 'no-referrer',
      'signal': abort.signal, if (body != null) 'body': body,
    }.jsify() as JSObject;
    if (closed || !live() || closed) throw const FormatException();
    final result = await _fetchPrivate(url.toString(), options).toDart;
    final mime = result.headers.get('Content-Type')?.split(';').first.trim().toLowerCase();
    final length = int.tryParse(result.headers.get('Content-Length') ?? '');
    final directives = (result.headers.get('Cache-Control') ?? '').split(',');
    if (closed || !live() || mime != 'application/json' ||
        length != null && (length < 0 || length > 1048576) ||
        !directives.any((x) => x.trim().toLowerCase() == 'no-store')) {
      throw const FormatException();
    }
    final value = (await result.text().toDart).toDart;
    if (closed || value.length > 1048576 || !live() || closed) throw const FormatException();
    return (status: result.status, text: value);
  } finally { stop(); }
}
