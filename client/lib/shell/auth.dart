import 'dart:async';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../identity/controller.dart';
import '../access/controller.dart';
import 'brand.dart';
import 'policy.dart';
import 'ports.dart';
import 'labels.dart';

class AuthPanel extends StatefulWidget {
  final Copy t;
  final bool pin;
  final PublicPolicy? policy;
  final PrivatePorts? api;
  final Boot? boot;
  final String platform;
  final String? scene;
  final VoidCallback reload;
  final VoidCallback failed;
  final bool Function() fresh;
  final Future<void> Function() onGate;
  const AuthPanel({
    super.key,
    required this.t,
    required this.pin,
    required this.policy,
    required this.api,
    required this.boot,
    required this.platform,
    required this.scene,
    required this.reload,
    required this.failed,
    required this.fresh,
    required this.onGate,
  });
  @override
  State<AuthPanel> createState() => _Auth();
}

class _Auth extends State<AuthPanel> {
  final input = TextEditingController(), extra = TextEditingController();
  final first = Uint8List(6), second = Uint8List(6);
  int used = 0;
  bool busy = false, changing = false, mailSent = false;
  String? error, phone;
  Purpose purpose = Purpose.login;
  Copy get t => widget.t;
  IdentityController get auth => widget.boot!.identity;
  AccessController? get access => widget.boot?.client.base.chat.access;
  PrivatePorts get api => widget.api!;
  bool stopped = false;
  bool handoff = false;
  bool get live => mounted && !stopped && widget.fresh();
  bool get demo => widget.scene != null;
  Stage get stage => widget.pin && !changing
      ? Stage.pin
      : demo
      ? widget.scene == 'S03'
            ? Stage.qr
            : Stage.number
      : auth.screen;
  void erase() {
    first.fillRange(0, 6, 0);
    second.fillRange(0, 6, 0);
    used = 0;
  }

  @override
  void dispose() {
    erase();
    input.dispose();
    extra.dispose();
    super.dispose();
  }

  // timeout() does not cancel the original future. Do not re-enable this
  // panel while an earlier bindLogin, digit or enrollment may still finish.
  void abandon() {
    if (!mounted || stopped) return;
    stopped = true;
    final failed = widget.failed;
    try {
      erase();
      phone = null;
      input.clear();
      extra.clear();
    } finally {
      failed();
    }
  }

  Future<void> run(Future<void> Function() task) async {
    if (busy || demo || !live) return;
    setState(() {
      busy = true;
      handoff = false;
      error = null;
    });
    try {
      await task().timeout(const Duration(seconds: 25));
    } on TimeoutException {
      abandon();
    } catch (_) {
      if (handoff) {
        abandon();
      } else if (live) {
        error = t.unavailable;
      }
    } finally {
      if (live)
        setState(() {
          busy = false;
        });
    }
  }

  Future<void> start(Purpose kind) async {
    if (kind != Purpose.link &&
        kind != Purpose.newOwner &&
        input.text.trim().isEmpty)
      throw const FormatException();
    final expected = switch (kind) {
      Purpose.login => Stage.email,
      Purpose.link => Stage.qr,
      _ => Stage.sms,
    };
    final destination = kind == Purpose.newOwner
        ? phone
        : await api.bindInput(Stage.number, [
            if (kind != Purpose.link) input.text.trim(),
            if (extra.text.isNotEmpty && kind == Purpose.signup) extra.text,
          ]);
    if (!live) return;
    if (destination == null || destination.isEmpty)
      throw const FormatException();
    input.clear();
    extra.clear();
    final controller = auth;
    await controller.start(kind, destination);
    if (!live) return;
    if (controller.screen != expected) {
      error = t.denied;
      return;
    }
    purpose = kind;
    mailSent = false;
    if (kind == Purpose.login) {
      phone = destination;
    }
  }

  Future<void> blocked(bool replace) async {
    final ref = api.boundNumber;
    if (replace && ref == null) throw const FormatException();
    await auth.fromBlocked(access!, replacementRef: replace ? ref : null);
    if (live) {
      changing = true;
      purpose = replace ? Purpose.newOwner : Purpose.login;
    }
  }

  Future<void> step([String? sealed]) async {
    final old = stage;
    if (old == Stage.profile &&
        !RegExp(r'^[A-Za-z][A-Za-z0-9_]{4,31}$').hasMatch(extra.text.trim())) {
      error = t(
        'Tên người dùng phải dài 5–32 ký tự, bắt đầu bằng chữ cái.',
        'Use 5–32 characters, starting with a letter.',
      );
      return;
    }
    if (sealed == null &&
        input.text.trim().isEmpty &&
        old != Stage.qr &&
        old != Stage.approval)
      throw const FormatException();
    final ref =
        sealed ??
        await api.bindInput(old, [
          input.text,
          if (old == Stage.profile) extra.text,
        ]);
    if (!live) return;
    input.clear();
    extra.clear();
    if (old == Stage.email && purpose != Purpose.login && !mailSent) {
      await auth.resend(destinationRef: ref);
      if (live) mailSent = true;
      return;
    }
    await auth.advance(ref);
    if (!live) return;
    if (auth.screen == old || auth.screen == Stage.closed) {
      error = t(
        'Không thể xác nhận. Kiểm tra lại hoặc bắt đầu lại.',
        'Unable to verify. Check and retry or start over.',
      );
      return;
    }
    final log = auth.takeForGate();
    final reg = auth.takeRegistration();
    if (log == null && reg == null) return;
    handoff = true;
    if (log != null) await api.bindLogin(log);
    if (!live) return;
    await api.renewControl();
    if (!live) return;
    await widget.boot!.client.foreground(online: api.online);
    if (!live) return;
    if (reg != null) await access!.completeEnrollment(reg.flow);
    if (live) await widget.onGate();
  }

  Future<void> type(int n) async {
    if (stage == Stage.pair) {
      if (n < 0) {
        if (used > 0) {
          --used;
          if (used < 6) {
            first[used] = 0;
          } else {
            second[used - 6] = 0;
          }
        }
        return;
      }
      if (used < 6) {
        first[used++] = n;
      } else {
        second[used++ - 6] = n;
      }
      if (used == 12) {
        try {
          if (List.generate(6, (i) => first[i] == second[i]).every((v) => v)) {
            error = t('Hai PIN phải khác nhau.', 'Use two different PINs.');
            return;
          }
          final ref = await api.bindPair(first, second);
          if (live) await step(ref);
        } finally {
          erase();
        }
      }
      return;
    }
    final a = access!;
    if (!a.canInput) return;
    if (n < 0) {
      a.backspace();
      return;
    }
    final last = a.digitCount == 5;
    handoff = last;
    await widget.boot!.client.digit(n);
    if (!live || !last) return;
    if (a.gate == Gate.pin) error = t('PIN chưa đúng.', 'Incorrect PIN.');
    await widget.onGate();
  }

  Widget field(
    String label, {
    bool secret = false,
    bool other = false,
    TextInputType? keyboard,
  }) => TextField(
    enabled: !demo && !busy,
    controller: other ? extra : input,
    keyboardType: keyboard,
    autocorrect: false,
    enableSuggestions: false,
    enableIMEPersonalizedLearning: false,
    autofillHints: null,
    obscureText: secret,
    decoration: InputDecoration(labelText: label),
  );
  Widget submit(
    String label,
    Future<void> Function() task, {
    bool minor = false,
  }) => minor
      ? TextButton(
          onPressed: busy || demo ? null : () => run(task),
          child: Text(label),
        )
      : FilledButton(
          onPressed: busy || demo ? null : () => run(task),
          child: Text(label),
        );
  List<Widget> keypad(BuildContext context) {
    final a = access,
        pair = stage == Stage.pair,
        blockedNow = !pair && a?.showAccountActions == true;
    final count = pair ? (used >= 6 ? used - 6 : used) : a?.digitCount ?? 0;
    final allowed = pair || a?.canInput == true;
    final gate = pair ? null : a?.gate;
    final remain = gate == Gate.timed ? a?.remaining : null;
    final seconds = remain == null || remain <= Duration.zero
        ? 0
        : 1 + (remain.inMicroseconds - 1) ~/ Duration.microsecondsPerSecond;
    final c = Theme.of(context).colorScheme;
    return [
      Text(
        pair
            ? (used < 6
                  ? t('Tạo PIN mở', 'Create unlock PIN')
                  : t('Tạo PIN xóa', 'Create deletion PIN'))
            : gate == Gate.remote
            ? t('Thiết bị bị khóa từ xa', 'Device locked remotely')
            : blockedNow || gate == Gate.timed
            ? t('Tạm khóa nhập PIN', 'PIN entry locked')
            : t('Nhập PIN', 'Enter PIN'),
        style: Theme.of(context).textTheme.headlineSmall,
        textAlign: TextAlign.center,
      ),
      if (pair && used >= 6)
        Text(
          t(
            'PIN này xóa tài khoản cũ và bắt đầu lại. Không thể hoàn tác.',
            'This PIN deletes your old account and starts over. This cannot be undone.',
          ),
        ),
      if (gate == Gate.remote)
        Text(
          t(
            'Mở mục Thiết bị trên một thiết bị khác đã đăng nhập để mở khóa.',
            'To unlock, open Devices on another signed-in device.',
          ),
          textAlign: TextAlign.center,
        )
      else if (remain != null)
        Text(
          seconds > 0
              ? '${seconds ~/ 60}:${(seconds % 60).toString().padLeft(2, '0')}'
              : t(
                  'Hết thời gian chờ. Bấm thử lại để kiểm tra.',
                  'Wait over. Tap retry to check.',
                ),
          textAlign: TextAlign.center,
        ),
      Semantics(
        label: '$count / 6',
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            for (int i = 0; i < 6; i++)
              Container(
                width: 14,
                height: 14,
                margin: const EdgeInsets.all(7),
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: i < count ? c.primary : null,
                  border: Border.all(width: 1.5, color: c.primary),
                ),
              ),
          ],
        ),
      ),
      for (final row in [
        [1, 2, 3],
        [4, 5, 6],
        [7, 8, 9],
        [-2, 0, -1],
      ])
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceEvenly,
          children: [
            for (final i in row)
              if (i == -2)
                const SizedBox(width: 60)
              else
                SizedBox(
                  width: 60,
                  height: 56,
                  child: TextButton(
                    style: TextButton.styleFrom(
                      backgroundColor: c.secondaryContainer,
                      shape: const CircleBorder(),
                      padding: EdgeInsets.zero,
                    ),
                    onPressed: allowed && !busy && !demo
                        ? () => run(() => type(i))
                        : null,
                    child: i == -1
                        ? Icon(
                            Icons.backspace_outlined,
                            semanticLabel: t('Xóa số', 'Delete digit'),
                          )
                        : Text('$i', style: const TextStyle(fontSize: 23)),
                  ),
                ),
          ],
        ),
      if (!pair && !allowed && !demo)
        TextButton(
          onPressed: demo || busy || stopped ? null : widget.reload,
          child: Text(t.retry),
        ),
      if (blockedNow) ...[
        submit(
          t('Đổi tài khoản', 'Change account'),
          () => blocked(false),
          minor: true,
        ),
        if (auth.canRegister && widget.policy?.stopSignup == false)
          submit(
            t('Không phải tôi - Đăng ký mới', 'Not me – Register again'),
            () => blocked(true),
            minor: true,
          ),
      ],
    ];
  }

  @override
  Widget build(BuildContext context) {
    final state = stage, p = widget.policy;
    final flow = state == Stage.email || state == Stage.sms;
    final enterMail =
        state == Stage.email && purpose != Purpose.login && !mailSent;
    final desktop = {'MC', 'WN', 'WB'}.contains(widget.platform);
    final heading = switch (state) {
      Stage.number => t('Đăng nhập', 'Sign in'),
      Stage.email =>
        enterMail
            ? t('Thêm email', 'Add email')
            : t('Xác minh email', 'Verify email'),
      Stage.sms => t('Xác minh số điện thoại', 'Verify phone'),
      Stage.approval => t('Đang chờ phê duyệt', 'Awaiting approval'),
      Stage.profile => t('Tạo hồ sơ', 'Create profile'),
      Stage.qr => t('Đăng nhập bằng QR', 'Sign in with QR'),
      _ => '',
    };
    final compact =
        MediaQuery.sizeOf(context).height < 480 &&
        (state == Stage.pin || state == Stage.pair || state == Stage.qr);
    final children = <Widget>[
      if (!compact) const Center(child: Emblem(size: 64)),
      if (heading.isNotEmpty)
        Text(
          heading,
          textAlign: TextAlign.center,
          style: Theme.of(context).textTheme.headlineSmall,
        ),
      if (p != null && p.maintenance != 'none' && state == Stage.number) ...[
        Text(p.message[t.vi ? 'vi' : 'en']!),
        if (p.until != null)
          Text('${t('Dự kiến đến', 'Until')} ${p.until!.toLocal()}'),
        TextButton(
          onPressed: demo || busy || stopped ? null : widget.reload,
          child: Text(t.retry),
        ),
      ],
      if (state == Stage.number) ...[
        field(t.action('phone'), keyboard: TextInputType.phone),
        if (!desktop && p?.registration == 'invitation')
          field(t('Mã mời đăng ký', 'Registration invite'), other: true),
        if (p?.stopLogin != true)
          submit(t('Tiếp tục', 'Continue'), () => start(Purpose.login)),
        if (desktop && p?.stopLogin != true)
          submit(
            t('Quét QR bằng điện thoại', 'Scan QR with your phone'),
            () => start(Purpose.link),
            minor: true,
          ),
        if (!desktop && p?.stopSignup != true)
          submit(
            t('Tạo tài khoản', 'Sign up'),
            () => start(Purpose.signup),
            minor: true,
          ),
      ],
      if (flow) ...[
        field(
          enterMail ? 'Email' : t('Mã xác minh', 'Verification code'),
          keyboard: enterMail
              ? TextInputType.emailAddress
              : TextInputType.number,
          secret: !enterMail,
        ),
        submit(enterMail ? t('Gửi mã', 'Send code') : t.confirm, () => step()),
        if (!enterMail)
          submit(
            t('Gửi lại mã', 'Resend code'),
            () => auth.resend(),
            minor: true,
          ),
        if (!demo && auth.showNewOwner && p?.stopSignup == false)
          submit(
            t('Không phải tôi - Đăng ký mới', 'Not me – Register again'),
            () => start(Purpose.newOwner),
            minor: true,
          ),
      ],
      if (state == Stage.qr) ...[
        widget.api?.qrView(account: false) ??
            Icon(
              Icons.qr_code_2,
              size: compact ? 96 : 128,
              semanticLabel: t('Chưa có mã', 'No code'),
            ),
        Text(
          t(
            'Quét và đồng ý trên điện thoại đã đăng nhập, rồi nhập PIN tại đây.',
            'Scan and approve on your signed-in phone, then enter your PIN here.',
          ),
        ),
        submit(t('Kiểm tra xác nhận', 'Check approval'), () => step()),
      ],
      if (state == Stage.profile) ...[
        field(t('Tên hiển thị', 'Display name')),
        field(t.action('username'), other: true),
        submit(t('Tiếp tục', 'Continue'), () => step()),
      ],
      if (state == Stage.approval)
        submit(t('Kiểm tra trạng thái', 'Check status'), () => step()),
      if (state == Stage.pin || state == Stage.pair) ...keypad(context),
      if (busy) const LinearProgressIndicator(),
      if (error != null)
        Semantics(
          liveRegion: true,
          child: Text(
            error!,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ),
      if (state != Stage.number && state != Stage.pin)
        submit(
          state == Stage.email && purpose == Purpose.login
              ? t('Đổi số', 'Change number')
              : t.cancel,
          () async {
            erase();
            input.clear();
            extra.clear();
            mailSent = false;
            phone = null;
            await auth.cancel();
            if (live) widget.reload();
          },
          minor: true,
        ),
    ];
    return Center(
      child: SingleChildScrollView(
        padding: EdgeInsets.symmetric(
          horizontal: 20,
          vertical: compact ? 6 : 20,
        ),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 348),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final w in children)
                Padding(
                  padding: EdgeInsets.symmetric(vertical: compact ? 2 : 6),
                  child: w,
                ),
            ],
          ),
        ),
      ),
    );
  }
}
