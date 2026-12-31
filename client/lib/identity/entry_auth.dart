import '../access/controller.dart' show Stamp;
import 'controller.dart';
import 'entry_device.dart';
import 'entry_policy.dart';

/// Native reservations must verify the current device, issuer, authorization,
/// policy, exact stage and opaque input ownership. Bind the immutable operation
/// and all resolved fields to its signature, including the QR decision boolean.
/// Commit must atomically verify and persist QR, OTP, PIN grants, edits and
/// registration state. Consume pair authorization exactly once, even across
/// ambiguous transport outcomes. Never issue a session from these operations.
///
/// The local profile and approval leases use commit with an empty result to
/// stage the profile for pairing or read authenticated committed approval,
/// respectively. Approval must never submit registration again. Resolve the
/// exact current step from authenticated durable local state by flow. Native
/// must atomically recheck and discard only a pending QR challenge locally.
/// For cancelAuth, verify the resolved purpose, step and exact flow ref against
/// a real cancellable server grant, including after QR claim. For beginEdit,
/// verify the live actor and fresh purpose-bound open-PIN authorization.
/// entryCurrent and lease.current must fence cancellation synchronously through
/// signing, callbacks and commit. Invalidation must revoke outstanding leases.
mixin EntryAuth implements AuthPort {
  EntryDevice get entryDevice;
  String get platformCode;
  String get buildVersion;
  String get localeCode;
  bool entryCurrent();
  Future<Bootstrap> localPolicy();
  Step? resolveEntryStep(String flow);
  void discardPendingQR(Step step);

  /// Bind or replace the live SMS step with its authenticated server challenge.
  /// Retire previous attempts and keep provider credentials inside the provider.
  Future<void> startPhone(Step step, String challenge);

  /// Consume the opaque input for the current SMS binding. Return a fresh
  /// protected one-use ref and its exact server challenge. Revalidate both
  /// against the live binding when reserving checkOTP. Never return credentials.
  Future<({String ref, String challenge})> usePhone(Step step, String input);

  /// Synchronously retire the matching SMS binding and outstanding refs.
  void cancelPhone(String flow);
  EntryLease reserveEntry(
    String op,
    Purpose purpose, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  });

  void _live() {
    if (!entryCurrent()) throw const FormatException();
  }

  Future<T> _guard<T>(Future<T> Function() action) async {
    try {
      _live();
      final result = await action();
      _live();
      return result;
    } catch (_) {
      throw const FormatException();
    }
  }

  String _purpose(Purpose purpose) => switch (purpose) {
    Purpose.login => 'login',
    Purpose.signup => 'signup',
    Purpose.newOwner => 'new_owner',
    Purpose.phone => 'change_phone',
    Purpose.email => 'change_email',
    Purpose.openPin => 'change_open',
    Purpose.erasePin => 'change_erase',
    Purpose.link => throw const FormatException(),
  };

  bool _registration(Purpose purpose) =>
      purpose == Purpose.signup || purpose == Purpose.newOwner;

  String _channel(Step step) => switch ((step.purpose, step.next)) {
    (Purpose.signup || Purpose.newOwner || Purpose.phone, Stage.sms) => 'sms',
    (Purpose.login || Purpose.signup || Purpose.newOwner || Purpose.email ||
        Purpose.openPin || Purpose.erasePin, Stage.email) => 'email',
    _ => throw const FormatException(),
  };

  Future<Map<String, Object>> _send(
    String op,
    Purpose purpose,
    bool Function(Map<String, Object>) matches, {
    Step? step,
    String? ref,
    Stamp? actor,
    String? challenge,
    String? binding,
    bool? accept,
  }) => _guard(() {
    final device = entryDevice;
    _live();
    return device.send(op, () {
      _live();
      final lease = reserveEntry(
        op,
        purpose,
        step: step,
        ref: ref,
        actor: actor,
        challenge: challenge,
        binding: binding,
        accept: accept,
      );
      try {
        _live();
        return (
          op: lease.op,
          key: lease.key,
          fields: lease.fields,
          sign: lease.sign,
          current: () => entryCurrent() && lease.current() && entryCurrent(),
          watch: lease.watch,
          commit: lease.commit,
          release: lease.release,
        );
      } catch (_) {
        lease.release();
        rethrow;
      }
    }, (fields) {
      _live();
      final matched = matches(fields);
      _live();
      return matched;
    });
  });

  @override
  Future<Bootstrap> policy() => _guard(() async {
    final local = await _guard(localPolicy);
    _live();
    final platform = platformCode;
    _live();
    final build = buildVersion;
    _live();
    final locale = localeCode;
    _live();
    final result = await readEntryPolicy(
      platform, build, locale, local, entryCurrent,
    );
    _live();
    return result;
  });

  @override
  Future<Step> begin(Purpose purpose, String destinationRef) => _guard(() async {
    final platform = platformCode;
    _live();
    if (destinationRef.isEmpty) throw const FormatException();
    final desktop = const {'MC', 'WN', 'WB'}.contains(platform);
    final mobile = const {'IP', 'AN', 'PA', 'TA'}.contains(platform);
    if (purpose == Purpose.link) {
      if (!desktop) throw const FormatException();
      final result = await _send(
        'createQR', purpose,
        (fields) => fields['platform'] == platform,
        ref: destinationRef,
      );
      _live();
      return Step(result['challenge_id'] as String, Stage.qr, purpose);
    }
    if (purpose == Purpose.login ? !mobile && !desktop :
        !_registration(purpose) || !mobile) {
      throw const FormatException();
    }
    final result = await _send(
      'startAuth', purpose,
      (fields) => fields['platform'] == platform &&
          fields['purpose'] == _purpose(purpose),
      ref: destinationRef,
    );
    _live();
    final stage = purpose == Purpose.login ? Stage.email : Stage.sms;
    if (result['next'] != stage.name) throw const FormatException();
    final step = Step(result['flow_id'] as String, stage, purpose);
    _live();
    await _sendOtp(step, null);
    _live();
    return step;
  });

  Future<Step> beginAccountEdit(Stamp actor, Purpose purpose, String ref) =>
      _guard(() async {
        if (!const {Purpose.phone, Purpose.email, Purpose.openPin,
            Purpose.erasePin}.contains(purpose) || !actor.valid || ref.isEmpty) {
          throw const FormatException();
        }
        _live();
        final result = await _send(
          'beginEdit', purpose,
          (fields) => fields['purpose'] == _purpose(purpose),
          actor: actor,
          ref: ref,
        );
        _live();
        final stage = purpose == Purpose.phone ? Stage.sms : Stage.email;
        final flow = result['flow_id'] as String;
        if (flow.isEmpty || result['next'] != stage.name) {
          throw const FormatException();
        }
        final step = Step(flow, stage, purpose);
        if (stage == Stage.sms) {
          await _startPhone(step, result);
          _live();
        }
        return step;
      });

  bool _phoneId(String value) =>
      RegExp(r'^[A-Za-z0-9_-]{1,96}$').hasMatch(value);

  void _requirePhoneStep(Step step) {
    _live();
    if (!_phoneId(step.flow) || _channel(step) != 'sms') {
      throw const FormatException();
    }
    final live = resolveEntryStep(step.flow);
    _live();
    if (live == null || live.flow != step.flow ||
        live.purpose != step.purpose || live.next != Stage.sms) {
      throw const FormatException();
    }
  }

  Future<void> _startPhone(Step step, Map<String, Object> result) async {
    final challenge = result['challenge_id'];
    if (challenge is! String || !_phoneId(challenge)) {
      throw const FormatException();
    }
    _requirePhoneStep(step);
    await startPhone(step, challenge);
    _live();
  }

  bool _matchesOtp(Map<String, Object> fields, Step step, String channel) =>
      fields['flow_id'] == step.flow &&
      fields['purpose'] == _purpose(step.purpose) &&
      fields['channel'] == channel;

  Future<void> _sendOtp(Step step, String? destinationRef) async {
    _live();
    final channel = _channel(step);
    if (step.flow.isEmpty ||
        (destinationRef != null &&
            (destinationRef.isEmpty || channel != 'email' ||
                !_registration(step.purpose)))) {
      throw const FormatException();
    }
    if (channel == 'sms') _requirePhoneStep(step);
    final result = await _send(
      'sendOTP', step.purpose,
      (fields) => _matchesOtp(fields, step, channel) &&
          fields['destination_ref'] == destinationRef,
      step: step,
      ref: destinationRef,
    );
    _live();
    if (channel == 'sms') {
      await _startPhone(step, result);
      _live();
    }
  }

  @override
  Future<void> resend(Step step, String? destinationRef) =>
      _guard(() => _sendOtp(step, destinationRef));

  void _local(String op, Step step, String ref) {
    _live();
    final lease = reserveEntry(op, step.purpose, step: step, ref: ref);
    try {
      _live();
      if (lease.op != op || !lease.current()) throw const FormatException();
      _live();
      final committed = lease.commit(const <String, Object>{});
      _live();
      if (!committed || !lease.current()) throw const FormatException();
      _live();
    } finally {
      lease.release();
    }
    _live();
  }

  @override
  Future<Step> advance(Step current, String boundInputRef) => _guard(() async {
    final flow = current.flow;
    final purpose = current.purpose;
    if (flow.isEmpty || boundInputRef.isEmpty) throw const FormatException();
    switch (current.next) {
      case Stage.sms:
      case Stage.email:
        final channel = _channel(current);
        var ref = boundInputRef;
        String? challenge;
        if (current.next == Stage.sms) {
          _requirePhoneStep(current);
          final phone = await usePhone(current, boundInputRef);
          _live();
          _requirePhoneStep(current);
          if (phone.ref.isEmpty || phone.ref == boundInputRef ||
              !_phoneId(phone.challenge)) {
            throw const FormatException();
          }
          ref = phone.ref;
          challenge = phone.challenge;
        }
        final result = await _send(
          'checkOTP', purpose,
          (fields) => _matchesOtp(fields, current, channel) &&
              (channel != 'sms' || fields['challenge_id'] == challenge),
          step: current,
          ref: ref,
        );
        _live();
        final next = switch (result['next']) {
          'email' => Stage.email,
          'profile' => Stage.profile,
          'pin' => Stage.pin,
          'edit' => Stage.edit,
          _ => throw const FormatException(),
        };
        return Step(flow, next, purpose);
      case Stage.qr:
        final platform = platformCode;
        _live();
        if (purpose != Purpose.link ||
            !const {'MC', 'WN', 'WB'}.contains(platform)) {
          throw const FormatException();
        }
        final result = await _send(
          'claimQR', purpose,
          (fields) => fields['challenge_id'] == flow,
          step: current,
          ref: boundInputRef,
          challenge: flow,
        );
        _live();
        if (result['flow_id'] != flow || result['next'] != 'pin') {
          throw const FormatException();
        }
        return Step(flow, Stage.pin, purpose);
      case Stage.profile:
        if (!_registration(purpose)) throw const FormatException();
        _local('profile', current, boundInputRef);
        return Step(flow, Stage.pair, purpose);
      case Stage.pair:
        if (!_registration(purpose)) throw const FormatException();
        final result = await _send(
          'register', purpose,
          (fields) => fields['flow_id'] == flow,
          step: current,
          ref: boundInputRef,
        );
        _live();
        final next = switch (result['state']) {
          'pending' => Stage.approval,
          'committed' => Stage.registered,
          _ => throw const FormatException(),
        };
        return Step(flow, next, purpose);
      case Stage.approval:
        if (!_registration(purpose)) throw const FormatException();
        _local('approval', current, boundInputRef);
        return Step(flow, Stage.registered, purpose);
      case Stage.edit:
        if (!const {Purpose.phone, Purpose.email, Purpose.openPin,
            Purpose.erasePin}.contains(purpose)) {
          throw const FormatException();
        }
        final result = await _send(
          'changeIdentity', purpose,
          (fields) => fields['flow_id'] == flow &&
              fields['purpose'] == _purpose(purpose),
          step: current,
          ref: boundInputRef,
        );
        _live();
        if (result['state'] != 'committed') throw const FormatException();
        return Step(flow, Stage.closed, purpose);
      default:
        throw const FormatException();
    }
  });

  @override
  Future<void> cancel(String flow) => _guard(() async {
    if (flow.isEmpty) throw const FormatException();
    _live();
    final step = resolveEntryStep(flow);
    _live();
    if (step == null || step.flow != flow) throw const FormatException();
    final purpose = step.purpose;
    switch (step.next) {
      case Stage.qr:
        if (purpose != Purpose.link) throw const FormatException();
        _live();
        discardPendingQR(step);
        _live();
        return;
      case Stage.sms:
        _channel(step);
        if (!_phoneId(flow)) throw const FormatException();
        _live();
        cancelPhone(flow);
        _live();
        break;
      case Stage.email:
        _channel(step);
        break;
      case Stage.profile:
      case Stage.pair:
      case Stage.approval:
        if (!_registration(purpose)) throw const FormatException();
        break;
      case Stage.pin:
        if (purpose != Purpose.login && purpose != Purpose.link) {
          throw const FormatException();
        }
        break;
      case Stage.edit:
        if (!const {Purpose.phone, Purpose.email, Purpose.openPin,
            Purpose.erasePin}.contains(purpose)) {
          throw const FormatException();
        }
        break;
      default:
        throw const FormatException();
    }
    _live();
    await _send(
      'cancelAuth', purpose,
      (fields) => fields['flow_id'] == flow,
      step: step,
      ref: flow,
    );
    _live();
  });

  @override
  Future<void> decide(
    Stamp actor,
    String challenge,
    String binding,
    bool accept,
  ) => _guard(() async {
    final platform = platformCode;
    _live();
    if (!const {'IP', 'AN'}.contains(platform) || !actor.valid ||
        challenge.isEmpty || binding.isEmpty) {
      throw const FormatException();
    }
    await _send(
      'approveQR', Purpose.link,
      (fields) => fields['challenge_id'] == challenge &&
          fields['binding'] == binding,
      actor: actor,
      challenge: challenge,
      binding: binding,
      accept: accept,
    );
    _live();
  });
}
