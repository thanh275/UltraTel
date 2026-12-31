import '../access/controller.dart';

enum Platform { ip, an, pa, ta, mc, wn, web }

enum Purpose { login, signup, newOwner, phone, email, openPin, erasePin, link }

enum Stage {
  boot,
  maintenance,
  update,
  number,
  sms,
  email,
  qr,
  profile,
  pair,
  approval,
  pin,
  edit,
  cancelled,
  registered,
  closed,
}

final class Bootstrap {
  final bool requiredUpgrade, stopAll, stopLogin, stopRegistration;
  const Bootstrap(
    this.requiredUpgrade,
    this.stopAll,
    this.stopLogin,
    this.stopRegistration,
  );
}

final class Step {
  final String flow;
  final Stage next;
  final Purpose purpose;
  const Step(this.flow, this.next, this.purpose);
}

// The transport owns secrets; this class receives only limited flow identifiers.
abstract interface class AuthPort {
  Future<Bootstrap> policy();
  Future<Step> begin(Purpose purpose, String destinationRef);
  Future<Step> advance(Step current, String boundInputRef);
  Future<void> cancel(String flow);
  Future<void> resend(Step step, String? destinationRef);
  // Server binds challenge, target and authenticated phone; never a contact QR.
  Future<void> decide(
    Stamp actor,
    String challenge,
    String binding,
    bool accept,
  );
}

final class IdentityController {
  final Platform platform;
  final AuthPort _api;
  IdentityController(this.platform, this._api);
  Bootstrap? _policy;
  Step? _step;
  String? _phoneRef;
  Stage _screen = Stage.boot;
  Stage get screen => _screen;
  int _epoch = 0;
  bool _busy = false;
  bool get desktop =>
      const {Platform.mc, Platform.wn, Platform.web}.contains(platform);
  bool get canRegister =>
      !desktop &&
      _policy?.stopRegistration == false &&
      _policy?.requiredUpgrade == false &&
      _policy?.stopAll == false;
  bool get numberActions =>
      _screen == Stage.email && _step?.purpose == Purpose.login;
  bool get showNewOwner => numberActions && canRegister;
  bool get offerQR =>
      desktop && _screen == Stage.number && _policy?.stopLogin == false;
  Future<void> bootstrap() async {
    final token = ++_epoch;
    _phoneRef = null;
    _busy = false;
    _step = null;
    _policy = null;
    _screen = Stage.boot;
    final policy = await _api.policy();
    if (token != _epoch) return;
    _policy = policy;
    _screen = policy.requiredUpgrade
        ? Stage.update
        : policy.stopAll
        ? Stage.maintenance
        : Stage.number;
  }

  bool _allowed(Purpose p) {
    final policy = _policy;
    if (policy == null || policy.requiredUpgrade || policy.stopAll)
      return false;
    return switch (p) {
      Purpose.link => offerQR,
      Purpose.login => !policy.stopLogin && _screen == Stage.number,
      Purpose.signup => canRegister && _screen == Stage.number,
      Purpose.newOwner => showNewOwner,
      _ => false,
    };
  }

  Future<void> start(Purpose purpose, String ref) async {
    if (_busy || ref.isEmpty || !_allowed(purpose)) return;
    if (purpose == Purpose.newOwner && ref != _phoneRef) return;
    if (purpose == Purpose.login) _phoneRef = ref;
    final token = ++_epoch;
    _busy = true;
    try {
      final old = _step;
      if (old != null) {
        await _api.cancel(old.flow);
        if (token != _epoch) return;
        _step = null;
        _screen = Stage.number;
      }
      final result = await _api.begin(purpose, ref);
      if (token != _epoch) return;
      final wanted = switch (purpose) {
        Purpose.login => Stage.email,
        Purpose.link => Stage.qr,
        _ => Stage.sms,
      };
      if (result.purpose != purpose ||
          result.next != wanted ||
          result.flow.isEmpty) {
        _screen = Stage.closed;
        return;
      }
      _step = result;
      _screen = wanted;
    } finally {
      if (token == _epoch) _busy = false;
    }
  }

  Future<void> resend({String? destinationRef}) async {
    final current = _step;
    if (current == null ||
        _busy ||
        _screen != current.next ||
        !const {Stage.sms, Stage.email}.contains(_screen))
      return;
    final bindMail =
        _screen == Stage.email &&
        const {Purpose.newOwner, Purpose.signup}.contains(current.purpose);
    if (destinationRef != null && (!bindMail || destinationRef.isEmpty)) return;
    final request = ++_epoch;
    _busy = true;
    try {
      await _api.resend(current, destinationRef);
    } finally {
      if (_epoch == request) _busy = false;
    }
  }

  Future<void> decideQR(
    AccessController access,
    String challenge,
    String binding, {
    required bool accept,
  }) async {
    if (!const {Platform.ip, Platform.an}.contains(platform) ||
        challenge.isEmpty ||
        binding.isEmpty ||
        _policy == null ||
        _policy!.requiredUpgrade ||
        _policy!.stopLogin ||
        _policy!.stopAll ||
        _busy)
      return;
    final request = ++_epoch;
    _busy = true;
    try {
      await access.read(
        (s) => _api.decide(s, challenge, binding, accept),
        (_) {},
        (_) {},
      );
    } finally {
      if (request == _epoch) _busy = false;
    }
  }

  // Use a server-bound destination reference, not free-form digits. This never
  // clears the ban or grants access to the existing account.
  Future<void> fromBlocked(
    AccessController access, {
    String? replacementRef,
  }) async {
    if (!access.showAccountActions || _busy) return;
    if (replacementRef == null) {
      await cancel();
      return;
    }
    if (!canRegister || replacementRef.isEmpty) return;
    final request = ++_epoch;
    _busy = true;
    try {
      final old = _step;
      _step = null;
      _screen = Stage.closed;
      if (old != null) await _api.cancel(old.flow);
      if (request != _epoch || !access.showAccountActions) return;
      final result = await _api.begin(Purpose.newOwner, replacementRef);
      if (request != _epoch) return;
      if (!access.showAccountActions ||
          result.flow.isEmpty ||
          result.next != Stage.sms ||
          result.purpose != Purpose.newOwner) {
        if (result.flow.isNotEmpty) await _api.cancel(result.flow);
        return;
      }
      _phoneRef = replacementRef;
      _step = result;
      _screen = Stage.sms;
    } finally {
      if (request == _epoch) _busy = false;
    }
  }

  // Enter only from a fresh, purpose-bound open-PIN check, not from a deep link.
  void acceptEditGrant(Step granted, bool Function(Step) stillAuthorized) {
    if (_policy == null ||
        _policy!.stopAll ||
        _policy!.requiredUpgrade ||
        _busy ||
        granted.flow.isEmpty ||
        !stillAuthorized(granted))
      return;
    if (!const {
      Purpose.phone,
      Purpose.email,
      Purpose.openPin,
      Purpose.erasePin,
    }.contains(granted.purpose))
      return;
    if (granted.next !=
        (granted.purpose == Purpose.phone ? Stage.sms : Stage.email))
      return;
    ++_epoch;
    _step = granted;
    _screen = granted.next;
  }

  Future<void> advance(String ref) async {
    final step = _step;
    if (_busy || step == null || ref.isEmpty || _screen != step.next) return;
    final next = switch (_screen) {
      Stage.sms => step.purpose == Purpose.phone ? {Stage.edit} : {Stage.email},
      Stage.email => switch (step.purpose) {
        Purpose.login => {Stage.pin},
        Purpose.signup || Purpose.newOwner => {Stage.profile},
        _ => {Stage.edit},
      },
      Stage.qr => {Stage.pin},
      Stage.profile => {Stage.pair},
      Stage.pair => {Stage.approval, Stage.registered},
      Stage.approval => {Stage.registered},
      Stage.edit => {Stage.closed},
      _ => <Stage>{},
    };
    if (next.isEmpty) return;
    final token = ++_epoch;
    _busy = true;
    try {
      final reply = await _api.advance(step, ref);
      if (token != _epoch) return;
      if (reply.flow != step.flow ||
          reply.purpose != step.purpose ||
          !next.contains(reply.next)) {
        _step = null;
        _screen = Stage.closed;
        return;
      }
      _screen = reply.next;
      _step = _screen == Stage.closed ? null : reply;
    } finally {
      if (token == _epoch) _busy = false;
    }
  }

  Step? takeRegistration() {
    if (_screen != Stage.registered || _busy) return null;
    final result = _step;
    _step = null;
    _screen = Stage.closed;
    _phoneRef = null;
    return result;
  }

  Step? takeForGate() {
    if (_screen != Stage.pin || _busy) return null;
    final step = _step;
    _step = null;
    _screen = Stage.closed;
    return step;
  }

  Future<void> cancel() async {
    final old = _step;
    _phoneRef = null;
    ++_epoch;
    _busy = false;
    _step = null;
    _screen = Stage.cancelled;
    final ticket = _epoch;
    try {
      if (old != null) await _api.cancel(old.flow);
    } finally {
      if (ticket == _epoch) await bootstrap();
    }
  }
}
