// @H4a H4b H4c K1d K1h
// Only the trusted adapter knows the leg proof. No access to chat when it is locked.
abstract interface class CallPort {
  Future<T?> send<T extends Object>(
    String op,
    Map<String, Object> body,
    String operation,
  );
  bool validRing(String id, int revision);
  void silence(String id);
  bool get protectedMedia;
  // Synchronous RT observation for this exact installed lease and device.
  // False on revoke, replacement, missing proof or a disconnected transport.
  // An HTTP receipt or the phase of the whole room is not this observation.
  bool connectedFor(Lease lease);
  void bind(String call, int seat);
  void stop();
  void suspend();
  // A path callback only permits a recovery attempt; it does not prove media.
  // Stop callbacks on cancel, rebind, stop or expiry. Never pass a chat token.
  void retryWithin(Duration limit, {required String call, required int seat,
      required Future<bool> Function() onPathReady});
  // Wait for the *installed* handle. The caller still samples connectedFor.
  Future<void> waitForLink(Lease lease, Duration limit);
  bool install(Lease lease);
  void release(Lease lease);
  Duration remaining(Lease lease);
  String nextOperation();
  // @K1c K1d K1e K2c
  void audio(bool on);
  void camera(bool on);
  void limitHeight(int height);
  bool localAccess(String source);
  Set<String> available(String category);
  void select(String category, String id);
  // Match the OS surface to the installed leg. Report closure or loss even
  // during entry. Return true only after the OS has accepted that surface.
  bool pictureInPicture(bool enabled, {Lease? lease, void Function()? onClosed});
}

// @H4a H4c K1d
final class Lease {
  final String call, handle, route;
  final int seat, epoch;
  final DateTime until;
  final bool mic, camera;
  const Lease(
    this.call,
    this.handle,
    this.route,
    this.seat,
    this.epoch,
    this.until,
    this.mic,
    this.camera,
  );
}

// @H4b K1e
final class Quality {
  final int height;
  final bool weak;
  const Quality(this.height, this.weak);
}

// @K1c K1e K1d K2c
final class Stage {
  final CallPort port;
  bool small = false,
      swapped = false,
      controls = true,
      wide = false,
      pip = false,
      weak = false;
  double x = 1, y = 1;
  final Map<String, String> selected = {};
  Stage(this.port);
  bool selectDevice(String category, String id) {
    if (!const {'input', 'output', 'camera'}.contains(category) ||
        !port.available(category).contains(id))
      return false;
    port.select(category, id);
    selected[category] = id;
    return true;
  }

  void devicesChanged({String? headset}) {
    for (final category in ['input', 'output', 'camera']) {
      final list = port.available(category);
      if (category == 'output' &&
          headset != null &&
          selectDevice(category, headset))
        continue;
      if (list.isEmpty) {
        selected.remove(category);
        continue;
      }
      if (!list.contains(selected[category]))
        selectDevice(category, list.first);
    }
  }

  void layout(double dx, double dy, {required bool landscape}) {
    wide = landscape;
    x = dx.clamp(0.0, 1.0).toDouble();
    y = dy.clamp(0.0, 1.0).toDouble();
  }

  void tap({bool tile = false}) {
    if (tile) {
      swapped = !swapped;
    } else {
      controls = !controls;
    }
  }

  void minimize(bool value) {
    small = value;
  }

  void leavePip() {
    final active = pip;
    pip = false;
    if (active) port.pictureInPicture(false);
  }

  void reset() {
    selected.clear();
    small = swapped = wide = weak = false;
    controls = true;
    x = y = 1;
    leavePip();
  }
}
