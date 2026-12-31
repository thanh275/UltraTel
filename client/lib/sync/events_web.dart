import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

@JS('WebSocket')
extension type _Socket._(JSObject _) implements JSObject {
  external _Socket(String url, String protocol);
  external String get url;
  external String get protocol;
  external int get readyState;
  external set onopen(JSFunction? handler);
  external set onmessage(JSFunction? handler);
  external set onclose(JSFunction? handler);
  external set onerror(JSFunction? handler);
  external void send(String text);
  external void close();
}

extension type _Event(JSObject _) implements JSObject {
  external JSAny? get data;
}

Future<void> runEventSocket(
  Uri url,
  String Function() openFrame,
  bool Function() current,
  void Function(void Function()) onCancel,
  void Function(String) receive,
) {
  const protocol = 'ultratel.v1';
  final done = Completer<void>();
  _Socket? socket;
  Timer? timer;
  var closed = false;
  var opened = false;
  var sent = false;

  void dispose(_Socket connection) {
    try { connection.onopen = null; } catch (_) {}
    try { connection.onmessage = null; } catch (_) {}
    try { connection.onclose = null; } catch (_) {}
    try { connection.onerror = null; } catch (_) {}
    try { connection.close(); } catch (_) {}
  }

  void stop() {
    if (closed) return;
    closed = true;
    timer?.cancel();
    timer = null;
    final connection = socket;
    socket = null;
    if (connection != null) dispose(connection);
    done.complete();
  }

  bool live() {
    if (!closed && current() && !closed) return true;
    stop();
    return false;
  }

  void arm(int seconds) {
    timer?.cancel();
    timer = Timer(Duration(seconds: seconds), stop);
  }

  try {
    final host = url.host;
    final address = 'wss://$host/v1/events';
    final label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
    final labels = host.split('.');
    if (url.toString() != address || host.length > 253 ||
        !labels.every(label.hasMatch) ||
        RegExp(r'^(?:[0-9]+|0x[0-9a-f]*)$').hasMatch(labels.last)) {
      stop();
      return done.future;
    }
    if (!live()) return done.future;
    onCancel(stop);
    if (!live()) return done.future;
    arm(8);
    if (!live()) return done.future;
    final connection = _Socket(address, protocol);
    if (closed) {
      dispose(connection);
      return done.future;
    }
    socket = connection;
    if (!live()) return done.future;

    bool ready() {
      if (live() && connection.url == address && live() &&
          connection.protocol == protocol && live() &&
          connection.readyState == 1 && live()) return true;
      stop();
      return false;
    }

    void handleOpen(_Event _) {
      try {
        if (closed) {
          dispose(connection);
          return;
        }
        if (opened) {
          stop();
          return;
        }
        opened = true;
        if (!ready()) return;
        final frame = openFrame();
        if (!ready()) return;
        if (frame.length > 12288 || utf8.encode(frame).length > 12288) {
          stop();
          return;
        }
        jsonDecode(frame);
        if (!ready()) return;
        connection.send(frame);
        if (!ready()) return;
        sent = true;
        arm(50);
      } catch (_) {
        stop();
      }
    }

    void handleMessage(_Event event) {
      try {
        if (!sent || !ready()) {
          stop();
          return;
        }
        final data = event.data;
        if (!live()) return;
        if (data == null || !data.isA<JSString>()) {
          stop();
          return;
        }
        final text = (data as JSString).toDart;
        if (text != 'refresh' && text != 'control' && text != 'heartbeat') {
          stop();
          return;
        }
        if (!ready()) return;
        arm(50);
        if (!live()) return;
        receive(text);
        live();
      } catch (_) {
        stop();
      }
    }

    void handleEnd(_Event _) => stop();

    try {
      connection.onclose = handleEnd.toJS;
      if (!live()) return done.future;
      connection.onerror = handleEnd.toJS;
      if (!live()) return done.future;
      connection.onmessage = handleMessage.toJS;
      if (!live()) return done.future;
      connection.onopen = handleOpen.toJS;
      live();
    } finally {
      if (closed) dispose(connection);
    }
  } catch (_) {
    stop();
  }
  return done.future;
}
