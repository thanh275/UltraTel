import 'dart:async';
import 'dart:convert';
import 'dart:io';

Future<void> runEventSocket(
  Uri url,
  String Function() openFrame,
  bool Function() current,
  void Function(void Function()) onCancel,
  void Function(String) receive,
) {
  final settled = Completer<void>();
  _ExactClient? client;
  WebSocket? socket;
  StreamSubscription<dynamic>? input;
  Timer? timer;
  var closed = false;

  void closeSocket(WebSocket connection) {
    try {
      connection.done.ignore();
      connection.close().ignore();
    } catch (_) {}
  }

  void stop() {
    if (closed) return;
    closed = true;
    timer?.cancel();
    timer = null;
    final subscription = input;
    input = null;
    final connection = socket;
    socket = null;
    try {
      subscription?.cancel().ignore();
    } catch (_) {}
    if (connection != null) closeSocket(connection);
    try {
      client?.close(force: true);
    } catch (_) {}
    settled.complete();
  }

  bool live() {
    if (closed) return false;
    try {
      if (current() && !closed &&
          (socket == null || socket!.readyState == WebSocket.open)) {
        return true;
      }
    } catch (_) {}
    stop();
    return false;
  }

  void armIdle() {
    timer?.cancel();
    timer = Timer(const Duration(seconds: 50), stop);
  }

  void handleMessage(dynamic message) {
    try {
      if (!live()) return;
      if (message is! String ||
          (message != 'refresh' && message != 'control' &&
              message != 'heartbeat')) {
        stop();
        return;
      }
      armIdle();
      if (!live()) return;
      receive(message);
      live();
    } catch (_) {
      stop();
    }
  }

  void sendOpening(WebSocket connection) {
    if (!live()) return;
    final frame = openFrame();
    if (!live()) return;
    if (frame.length > 12288 || utf8.encode(frame).length > 12288) {
      stop();
      return;
    }
    jsonDecode(frame);
    if (!live()) return;
    connection.add(frame);
    if (!live()) return;
    armIdle();
  }

  Future<void> connect() async {
    try {
      final host = url.host;
      final labels = host.split('.');
      final label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
      if (host.length > 253 || labels.any((part) => !label.hasMatch(part)) ||
          !RegExp(r'[a-z]').hasMatch(labels.last) ||
          url.toString() != 'wss://$host/v1/events') {
        stop();
        return;
      }
      if (!live()) return;
      onCancel(stop);
      if (!live()) return;
      timer = Timer(const Duration(seconds: 8), stop);
      final exact = _ExactClient(host, live);
      client = exact;
      if (!live()) return;
      final pending = WebSocket.connect(
        url.toString(),
        protocols: const ['ultratel.v1'],
        maxPayloadLength: 64,
        compression: CompressionOptions.compressionOff,
        customClient: exact,
      );
      live();
      final connection = await pending;
      if (closed) {
        closeSocket(connection);
        return;
      }
      socket = connection;
      connection.done.then<void>((_) => stop(), onError: (Object _) => stop()).ignore();
      if (!live()) return;
      if (!exact.verified || connection.protocol != 'ultratel.v1') {
        stop();
        return;
      }
      if (!live()) return;
      final subscription = connection.listen(
        handleMessage,
        onError: (Object _) => stop(),
        onDone: stop,
        cancelOnError: true,
      );
      if (closed) {
        subscription.cancel().ignore();
        return;
      }
      input = subscription;
      if (!live()) return;
      sendOpening(connection);
    } catch (_) {
      stop();
    }
  }

  unawaited(connect());
  return settled.future;
}

final class _ExactClient implements HttpClient {
  _ExactClient(this._host, this._live);

  final String _host;
  final bool Function() _live;
  final HttpClient _delegate = HttpClient()..findProxy = ((_) => 'DIRECT');
  bool _used = false;
  bool verified = false;

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async {
    final clean = Uri.https(_host, '/v1/events');
    if (_used || method != 'GET' || url.scheme != 'https' ||
        url.host != _host || url.port != 443 || url.userInfo.isNotEmpty ||
        url.path != '/v1/events' || url.query.isNotEmpty ||
        url.fragment.isNotEmpty || url.authority != clean.authority ||
        !_live()) {
      throw const FormatException();
    }
    _used = true;
    final pending = _delegate.openUrl(method, clean);
    _live();
    final request = await pending;
    request.done.ignore();
    try {
      if (!_live() || request.uri.toString() != clean.toString()) {
        throw const FormatException();
      }
      request.followRedirects = false;
      if (!_live()) throw const FormatException();
      verified = true;
      return request;
    } catch (_) {
      request.abort();
      rethrow;
    }
  }

  @override
  void close({bool force = false}) => _delegate.close(force: force);

  Never _unsupported() => throw UnsupportedError('Unsupported operation');

  @override
  Duration get idleTimeout => _delegate.idleTimeout;
  @override
  set idleTimeout(Duration value) => _unsupported();
  @override
  Duration? get connectionTimeout => _delegate.connectionTimeout;
  @override
  set connectionTimeout(Duration? value) => _unsupported();
  @override
  int? get maxConnectionsPerHost => _delegate.maxConnectionsPerHost;
  @override
  set maxConnectionsPerHost(int? value) => _unsupported();
  @override
  bool get autoUncompress => _delegate.autoUncompress;
  @override
  set autoUncompress(bool value) => _unsupported();
  @override
  String? get userAgent => _delegate.userAgent;
  @override
  set userAgent(String? value) => _unsupported();

  @override
  Never open(String method, String host, int port, String path) => _unsupported();
  @override
  Never get(String host, int port, String path) => _unsupported();
  @override
  Never getUrl(Uri url) => _unsupported();
  @override
  Never post(String host, int port, String path) => _unsupported();
  @override
  Never postUrl(Uri url) => _unsupported();
  @override
  Never put(String host, int port, String path) => _unsupported();
  @override
  Never putUrl(Uri url) => _unsupported();
  @override
  Never delete(String host, int port, String path) => _unsupported();
  @override
  Never deleteUrl(Uri url) => _unsupported();
  @override
  Never patch(String host, int port, String path) => _unsupported();
  @override
  Never patchUrl(Uri url) => _unsupported();
  @override
  Never head(String host, int port, String path) => _unsupported();
  @override
  Never headUrl(Uri url) => _unsupported();

  @override
  set authenticate(Object? value) => _unsupported();
  @override
  set connectionFactory(Object? value) => _unsupported();
  @override
  set findProxy(Object? value) => _unsupported();
  @override
  set authenticateProxy(Object? value) => _unsupported();
  @override
  set badCertificateCallback(Object? value) => _unsupported();
  @override
  set keyLog(Object? value) => _unsupported();
  @override
  void addCredentials(Uri url, String realm, HttpClientCredentials credentials) =>
      _unsupported();
  @override
  void addProxyCredentials(String host, int port, String realm,
          HttpClientCredentials credentials) =>
      _unsupported();
}
