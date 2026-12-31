/// Immutable device-only event for an authorized in-process receiver.
/// Never accept raw push, JS or MethodChannel input as a verified event.
/// Only call.ringing may carry a minimal authorized caller, audio/video mode
/// and group flag. Otherwise caller and mode are empty and group is false.
/// Seat is positive only for an authenticated own-seat event, otherwise zero.
/// For rtc.revoked, revokedThrough is the exact authenticated rtc.Fence.Through
/// bound to this device and seat, never the call revision.
///
/// The host must authenticate the device, installation, environment, session
/// and generation, exact event, lifetime and current revocation state.
/// consume must atomically verify and burn the exact proof and persist the
/// monotonic sequence exactly once, even if the return value is lost.
/// current remains valid through handoff after consume while authority is
/// current. The receiver validates shape and rights before invoking consume.
typedef CallEvent = ({
  int sequence,
  String kind,
  String call,
  int revision,
  int seat,
  int revokedThrough,
  String caller,
  String mode,
  bool group,
  bool Function() current,
  bool Function() consume,
});

/// The host serializes offers using a durable monotonic sequence and live
/// fences, only after registration returns. There is no implicit replay.
/// The host owns cleanup and must interrupt stale streams on revocation.
/// Registration is single-use per instance and returns a synchronous disposer.
abstract interface class CallEventSource {
  void Function() watchCallEvents(Future<bool> Function(CallEvent) accept);
}
