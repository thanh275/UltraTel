import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

const window = MethodChannel('app.ultratel/window');
Future<String> readPublic(Uri url) async {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 6);
  try {
    final req = await client.getUrl(url);
    req.followRedirects = false;
    req.headers.set('Accept', 'application/json');
    req.headers.set('Cache-Control', 'no-store');
    final reply = await req.close();
    if (reply.statusCode != 200 ||
        reply.headers.contentType?.mimeType != 'application/json')
      throw const FormatException();
    final bytes = <int>[];
    await for (final group in reply.timeout(const Duration(seconds: 5))) {
      if (bytes.length + group.length > 32768) throw const FormatException();
      bytes.addAll(group);
    }
    return utf8.decode(bytes);
  } finally {
    client.close(force: true);
  }
}

void bind(void Function(String, Object?) on) {
  window.setMethodCallHandler((call) async {
    on(call.method, call.arguments);
  });
}

void detach() {
  window.setMethodCallHandler(null);
}

void broadcast(String event) {}
Future<T?> invoke<T>(String method, [Object? args]) async {
  try {
    return await window
        .invokeMethod<T>(method, args)
        .timeout(const Duration(seconds: 4));
  } on Exception {
    return null;
  }
}

void veil(bool active) {}

Future<({int status, String text})> privateExchange(
  String method, Uri url, Map<String, String> headers, String? body,
  bool Function() live, void Function(void Function()) onCancel,
) async {
  // No pooled cookie jar, automatic redirects or retries on an old socket.
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 6);
  var closed = false;
  void stop() {
    if (closed) return;
    closed = true;
    client.close(force: true);
  }
  void check() { if (closed || !live() || closed) throw const FormatException(); }
  try {
    onCancel(stop);
    check();
    final request = await client.openUrl(method, url);
    check();
    request.followRedirects = false;
    request.persistentConnection = false;
    headers.forEach((name, value) => request.headers.set(name, value));
    if (body != null) {
      final bytes = utf8.encode(body);
      request.contentLength = bytes.length;
      check();
      request.add(bytes);
    }
    check();
    final response = await request.close();
    check();
    if (response.headers.contentType?.mimeType != 'application/json' ||
        response.contentLength > 1048576 || response.isRedirect ||
        !(response.headers['cache-control'] ?? const <String>[]).expand((x) => x.split(',')).any((x) => x.trim().toLowerCase() == 'no-store')) {
      throw const FormatException();
    }
    final buffer = <int>[];
    await for (final chunk in response) {
      check();
      if (buffer.length + chunk.length > 1048576) throw const FormatException();
      buffer.addAll(chunk);
    }
    check();
    return (status: response.statusCode, text: utf8.decode(buffer));
  } finally { stop(); }
}
