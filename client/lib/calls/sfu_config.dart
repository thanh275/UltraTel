import 'dart:convert';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:livekit_client/livekit_client.dart' as lk;

import 'media.dart' show Lease;

final class SfuConfig {
  final String endpoint, room, participant, pin;
  final lk.BaseKeyProvider keys;
  final String? _turnUrl, _turnUsername, _turnCredential;

  /// Only an independently verified issuer may supply these values. The issuer
  /// must bind every field to the exact device, seat and proof and enforce
  /// expiry and revocation.
  const SfuConfig({
    required this.endpoint,
    required this.room,
    required this.participant,
    required this.pin,
    required this.keys,
    String? turnUrl,
    String? turnUsername,
    String? turnCredential,
  }) : _turnUrl = turnUrl,
       _turnUsername = turnUsername,
       _turnCredential = turnCredential;

  static final _label = RegExp(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');
  static final _tld = RegExp(r'^[a-z]{2,63}$');
  static final _number = RegExp(r'^([0-9]+|0x[0-9a-f]+)$');
  static final _opaque = RegExp(r'^[0-9a-f]{32,64}$');
  static final _turn = RegExp(r'^turns:([^:]+):([1-9][0-9]{0,4})\?transport=tcp$');
  static final _printable = RegExp(r'^[\x20-\x7e]{1,256}$');

  static bool _validHost(String host) {
    if (host.length > 253 ||
        host.endsWith('.localhost') ||
        host.endsWith('.livekit.cloud') ||
        host.endsWith('.livekit.run')) {
      return false;
    }
    final labels = host.split('.');
    return labels.length >= 2 &&
        _tld.hasMatch(labels.last) &&
        labels.every((label) =>
            _label.hasMatch(label) &&
            !label.startsWith('xn--') &&
            !_number.hasMatch(label));
  }

  bool _validPin() {
    if (pin.length != 51 || !pin.startsWith('sha256/')) return false;
    final encoded = pin.substring(7);
    try {
      final bytes = base64Decode(encoded);
      return bytes.length == 32 && base64Encode(bytes) == encoded;
    } on FormatException {
      return false;
    }
  }

  bool accepts(Lease lease) {
    final relay = lease.route == 'sfu-relay';
    if (kIsWeb || (!relay && lease.route != 'sfu') ||
        !endpoint.startsWith('wss://') ||
        !_opaque.hasMatch(room) || !_opaque.hasMatch(participant) ||
        room == participant || room == lease.call || room == lease.handle ||
        participant == lease.call || participant == lease.handle ||
        !_validPin()) {
      return false;
    }
    final host = endpoint.substring(6);
    if (!_validHost(host) || keys.options.sharedKey) return false;
    if (!relay) {
      return _turnUrl == null && _turnUsername == null && _turnCredential == null;
    }
    final match = _turn.firstMatch(_turnUrl ?? '');
    return match != null &&
        _validHost(match[1]!) && match[1] != host &&
        int.parse(match[2]!) <= 65535 &&
        _printable.hasMatch(_turnUsername ?? '') &&
        _printable.hasMatch(_turnCredential ?? '');
  }

  lk.Room createRoom(Lease lease) {
    if (!accepts(lease)) throw StateError('Invalid SFU configuration');
    lk.disableLogging();
    final host = endpoint.substring(6);
    return lk.Room(
      roomOptions: lk.RoomOptions(
        encryption: lk.E2EEOptions(keyProvider: keys),
        networkOptions: lk.NetworkOptions(
          certificatePinning: lk.CertificatePinningOptions(
            rules: [
              lk.CertificatePinningRule(hosts: [host], primaryPins: [pin]),
            ],
          ),
        ),
        fastPublish: false,
        enableVisualizer: false,
        stopLocalTrackOnUnpublish: true,
      ),
    );
  }

  lk.ConnectOptions options(Lease lease) {
    if (!accepts(lease)) throw StateError('Invalid SFU configuration');
    final relay = lease.route == 'sfu-relay';
    return lk.ConnectOptions(
      autoSubscribe: false,
      rtcConfiguration: lk.RTCConfiguration(
        iceServers: <lk.RTCIceServer>[
          if (relay)
            lk.RTCIceServer(
              urls: [_turnUrl!],
              username: _turnUsername!,
              credential: _turnCredential!,
            ),
        ],
        iceTransportPolicy: relay
            ? lk.RTCIceTransportPolicy.relay
            : lk.RTCIceTransportPolicy.all,
      ),
    );
  }
}
