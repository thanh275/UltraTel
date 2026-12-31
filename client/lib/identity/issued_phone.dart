import 'controller.dart';
import 'device_outcome.dart';
import 'entry_claims.dart';
import 'entry_strings.dart';
import 'issued_entry.dart';
import 'live_phone.dart';
import 'phone_admission.dart';

/// Only the authenticated SMS permit reveals the destination to Firebase.
/// take verifies consent, expiry, issuer and the signed command in one
/// durable transition. Moving the provider proof into an entry reservation
/// consumes this authorization. Erasure must never undo that transfer.
typedef SmsPermit = ({
  Object authority,
  int revision,
  DateTime expires,
  String number,
});

abstract interface class SmsVault {
  SmsPermit take(Object owner, EntryImage expected, Object receipt);
  bool holds(Object owner, Object authority);
  String consumeInput(Object authority, String sealed);
  String protectProvider(Object authority, String proof);
  void erase(Object owner);
}

final class _Consent {
  _Consent(this.handle, this.phone, this.grant);
  final Object handle;
  final PhoneTicket phone;
  final PublishedEntry grant;
  Object? authority;
  int revision = 0;
  DateTime? expires, time;
  bool running = false, cancelled = false, entered = false, sealed = false;
}

final class IssuedPhone {
  IssuedPhone(this.epoch, this.entries, this.store);
  final DeviceEpoch epoch;
  final IssuedEntry entries;
  final SmsVault store;
  final _spent = Expando<bool>();
  _Consent? _permit;
  bool _closed = false, _reading = false, _erasing = false;
  Never _deny() => throw const FormatException();

  bool _claiming = false;
  bool _held(_Consent p) =>
      entries.admitting && !_closed && !p.cancelled && identical(_permit, p);
  void _drain(_Consent p) {
    if (!identical(_permit, p) || !p.cancelled || p.running || _reading) return;
    _permit = null;
    _erasing = true;
    try {
      store.erase(p.handle);
    } catch (_) {
      _closed = true;
      _deny();
    } finally {
      _erasing = false;
    }
  }

  SmsRights? _rights(Object ticket, Object handle) {
    final p = _permit;
    if (_reading ||
        !identical(epoch.ticket, ticket) ||
        p == null ||
        !identical(handle, p.handle) ||
        !_held(p) ||
        p.authority == null)
      return null;
    _reading = true;
    try {
      final image = p.grant.image;
      if (!epoch.current(image) ||
          !_held(p) ||
          !store.holds(handle, p.authority!) ||
          !_held(p))
        return null;
      if (!epoch.current(image) || !_held(p)) return null;
      final time = epoch.now();
      if (!image.liveStep(time) ||
          !image.device.pinGrant.live ||
          p.time != null && time.isBefore(p.time!) ||
          !liveDeadline(p.expires, time) ||
          !_held(p))
        return null;
      p.time = time;
      return (
        ticket: p.phone,
        installation: epoch.installation,
        now: time,
        expires: p.expires!,
        consent: true,
        revision: p.revision,
      );
    } finally {
      _reading = false;
      _drain(p);
    }
  }

  String _claim(Object ticket, Object handle, PhoneTicket phone) {
    if (_closed ||
        !entries.admitting ||
        _claiming ||
        _reading ||
        _erasing ||
        _permit != null ||
        !identical(ticket, epoch.ticket))
      _deny();
    _claiming = true;
    try {
      final turn = entries.turn;
      epoch.require(ticket);
      if (!entries.admitting || entries.turn != turn) _deny();
      return _consumeClaim(ticket, handle, phone);
    } finally {
      _claiming = false;
    }
  }

  String _consumeClaim(Object ticket, Object handle, PhoneTicket phone) {
    if (_closed ||
        _reading ||
        _erasing ||
        _permit != null ||
        _spent[handle] == true)
      _deny();
    _spent[handle] = true;
    final output = entries.take(EntryOutput.sms);
    if (output == null) _deny();
    final image = output.image;
    final p = _Consent(handle, phone, output);
    _permit = p;
    p.running = true;
    var accepted = false;
    try {
      if (phone.project != 'ultratel-app' ||
          phone.environment != epoch.release.environment ||
          phone.platform != image.device.platform ||
          !const {'IP', 'AN', 'PA', 'TA'}.contains(phone.platform) ||
          phone.step.next != Stage.sms ||
          !otpStage(phone.step) ||
          !entryId(phone.step.flow) ||
          !sameStep(image.step, phone.step) ||
          image.challenge != phone.challenge ||
          !entryId(phone.challenge) ||
          !epoch.current(image) ||
          !image.liveStep(epoch.now()) ||
          !image.device.pinGrant.live ||
          !_held(p))
        _deny();
      final permit = store.take(handle, image, output.receipt);
      if (_spent[permit.authority] == true) _deny();
      _spent[permit.authority] = true;
      p.authority = permit.authority;
      p.expires = permit.expires;
      p.revision = permit.revision;
      if (!entryNumber(permit.revision) ||
          !permit.expires.isUtc ||
          image.expires == null ||
          permit.expires.isAfter(image.expires!) ||
          !RegExp(r'^\+[1-9][0-9]{1,14}$').hasMatch(permit.number) ||
          _rights(ticket, handle) == null)
        _deny();
      accepted = true;
      return permit.number;
    } finally {
      p.running = false;
      if (!accepted) p.cancelled = true;
      _drain(p);
    }
  }

  String _move(
    Object ticket,
    Object handle,
    String value, {
    required bool provider,
  }) {
    final p = _permit;
    if (_closed ||
        _reading ||
        p == null ||
        !_held(p) ||
        p.running ||
        !identical(p.handle, handle) ||
        !identical(ticket, epoch.ticket) ||
        p.sealed ||
        p.entered != provider ||
        value.trim().isEmpty ||
        value.length > 8192)
      _deny();
    p.running = true;
    p.entered = true;
    p.sealed = provider;
    var accepted = false;
    try {
      if (_rights(ticket, handle) == null) _deny();
      final result = provider
          ? store.protectProvider(p.authority!, value)
          : store.consumeInput(p.authority!, value);
      if (result == value ||
          result.trim().isEmpty ||
          result.trim() != result ||
          !provider && !RegExp(r'^[0-9]{6}$').hasMatch(result) ||
          _rights(ticket, handle) == null)
        _deny();
      accepted = true;
      return result;
    } finally {
      p.running = false;
      if (!accepted) p.cancelled = true;
      _drain(p);
    }
  }

  void invalidate() {
    final p = _permit;
    if (p != null) {
      p.cancelled = true;
      _drain(p);
    }
  }

  void close() {
    _closed = true;
    invalidate();
  }

  PhonePrimitives get primitives => (
    installation: (ticket, platform, environment, project) {
      final turn = entries.turn;
      if (_closed ||
          !entries.admitting ||
          !identical(epoch.ticket, ticket) ||
          platform != epoch.release.grant.platform ||
          environment != epoch.release.environment ||
          project != 'ultratel-app')
        return null;
      final image = epoch.read();
      return _closed || !entries.admitting || turn != entries.turn
          ? null
          : image.device.installation;
    },
    claim: _claim,
    rights: _rights,
    code: (t, h, v) => _move(t, h, v, provider: false),
    seal: (t, h, v) => _move(t, h, v, provider: true),
    revoke: (ticket, handle) {
      if (identical(ticket, epoch.ticket) && identical(handle, _permit?.handle))
        invalidate();
    },
  );
}
