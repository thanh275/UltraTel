import Cocoa
import FlutterMacOS
import ServiceManagement
import ImageIO
import AVFoundation

final class MainFlutterWindow: NSWindow, NSWindowDelegate, NSDraggingDestination {
  private var bridge: FlutterMethodChannel?
  private var callAttempt: CallAttempt?
  private var callAccessClosed = false

  @MainActor private final class CallAttempt {
    weak var window: MainFlutterWindow?
    weak var channel: FlutterMethodChannel?
    let generation: Int64
    let media: AVMediaType
    let deadline = DispatchTime.now() + .seconds(40)
    private var reply: FlutterResult?

    init(_ window: MainFlutterWindow, _ channel: FlutterMethodChannel, _ media: AVMediaType, _ reply: @escaping FlutterResult) {
      self.window = window
      self.channel = channel
      self.generation = window.generation
      self.media = media
      self.reply = reply
    }

    var isCurrent: Bool {
      guard let window, let channel else { return false }
      return window.callAttempt === self && window.bridge === channel &&
        window.generation == generation && !window.callAccessClosed &&
        window.canShow && !window.covered && window.isKeyWindow &&
        NSApp.keyWindow === window && NSApp.isActive && !NSApp.isHidden &&
        window.attachedSheet == nil && DispatchTime.now() < deadline
    }

    func finish(_ granted: Bool) {
      guard let reply else { return }
      var allowed = false
      if #available(macOS 10.14, *), granted, isCurrent {
        allowed = AVCaptureDevice.authorizationStatus(for: media) == .authorized && isCurrent
      }
      self.reply = nil
      if window?.callAttempt === self { window?.callAttempt = nil }
      reply(allowed)
    }
  }

  deinit {
    let pending = callAttempt
    DispatchQueue.main.async { pending?.finish(false) }
  }
  private var status: NSStatusItem?
  private let curtain = NSView()
  private var generation: Int64 = 0
  private var announced: Int64?
  private var acceptingFrame = false
  private var covered = true
  private var parked = false
  private var quitting = false
  private(set) var canTerminate = false
  private var blockers = Set<String>()
  private var pasteClock: Timer?
  private var lastChange = -1
  private let limit = 16 * 1024 * 1024

  override func awakeFromNib() {
    let controller = FlutterViewController()
    let original = frame
    contentViewController = controller
    setFrame(original, display: true)
    super.awakeFromNib()
    isRestorable = false
    isReleasedWhenClosed = false
    delegate = self
    curtain.wantsLayer = true
    curtain.layer?.backgroundColor = NSColor(srgbRed: 19/255, green: 28/255, blue: 38/255, alpha: 1).cgColor
    curtain.autoresizingMask = [.width, .height]
    bridge = FlutterMethodChannel(name: "app.ultratel/window", binaryMessenger: controller.engine.binaryMessenger)
    bridge?.setMethodCallHandler { [weak self, weak channel = bridge] call, reply in
      if call.method == "callAccess" {
        guard let self, let channel, self.bridge === channel else { reply(false); return }
        self.callAccess(call.arguments, channel, reply)
        return
      }
      guard let self else { reply(FlutterMethodNotImplemented); return }
      self.handle(call, reply)
    }
    cover()
    registerForDraggedTypes([.fileURL, .png, .tiff])
    installMenu()
    observeSession()
    DispatchQueue.main.async { [weak self] in self?.announce() }
  }

  private func installMenu() {
    let vi = Locale.preferredLanguages.first?.hasPrefix("vi") == true
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    let icon = NSApp.applicationIconImage.copy() as? NSImage
    icon?.size = NSSize(width: 18, height: 18)
    item.button?.image = icon
    item.button?.toolTip = "UltraTel"
    let menu = NSMenu(title: "UltraTel")
    menu.addItem(withTitle: vi ? "Mở UltraTel" : "Open UltraTel", action: #selector(restoreMain), keyEquivalent: "").target = self
    menu.addItem(.separator())
    menu.addItem(withTitle: vi ? "Thoát UltraTel" : "Quit UltraTel", action: #selector(requestQuit), keyEquivalent: "").target = self
    item.menu = menu
    status = item
  }

  private func observeSession() {
    let app = NotificationCenter.default
    app.addObserver(self, selector: #selector(cancelCallAccess), name: NSApplication.didResignActiveNotification, object: NSApp)
    app.addObserver(self, selector: #selector(closeCallAccess), name: NSApplication.willTerminateNotification, object: NSApp)
    app.addObserver(self, selector: #selector(closeCallAccess), name: NSWindow.willCloseNotification, object: self)
    app.addObserver(self, selector: #selector(hideApp), name: NSApplication.willHideNotification, object: NSApp)
    app.addObserver(self, selector: #selector(showApp), name: NSApplication.didUnhideNotification, object: NSApp)
    let workspace = NSWorkspace.shared.notificationCenter
    for name in [NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.screensDidSleepNotification] {
      workspace.addObserver(self, selector: #selector(suspendSession(_:)), name: name, object: nil)
    }
    for name in [NSWorkspace.sessionDidBecomeActiveNotification, NSWorkspace.screensDidWakeNotification] {
      workspace.addObserver(self, selector: #selector(resumeSession(_:)), name: name, object: nil)
    }
    // Advisory only. An unlock notification never authenticates a user.
    let center = DistributedNotificationCenter.default()
    center.addObserver(self, selector: #selector(suspendSession(_:)), name: .init("com.apple.screenIsLocked"), object: nil, suspensionBehavior: .deliverImmediately)
    center.addObserver(self, selector: #selector(resumeSession(_:)), name: .init("com.apple.screenIsUnlocked"), object: nil, suspensionBehavior: .deliverImmediately)
  }

  private func reason(_ note: Notification) -> String {
    switch note.name {
    case NSWorkspace.sessionDidBecomeActiveNotification, NSWorkspace.sessionDidResignActiveNotification: return "session"
    case NSWorkspace.screensDidSleepNotification, NSWorkspace.screensDidWakeNotification: return "display"
    default: return "lock"
    }
  }

  @objc private func suspendSession(_ note: Notification) {
    blockers.insert(reason(note))
    obscure("screenLock")
  }

  @objc private func resumeSession(_ note: Notification) {
    blockers.remove(reason(note))
    announce()
  }

  private func cover() {
    covered = true
    cancelCallAccess()
    pasteClock?.invalidate()
    pasteClock = nil
    guard let root = contentView else { return }
    makeFirstResponder(nil)
    curtain.frame = root.bounds
    if curtain.superview !== root { root.addSubview(curtain, positioned: .above, relativeTo: nil) }
    root.setAccessibilityChildren([curtain])
    root.displayIfNeeded()
  }

  private func obscure(_ name: String) {
    generation += 1
    announced = nil
    acceptingFrame = false
    cover()
    bridge?.invokeMethod(name, arguments: nil)
  }

  private var canShow: Bool {
    isVisible && !isMiniaturized && !NSApp.isHidden && !parked && blockers.isEmpty && !quitting
  }

  private func announce() {
    guard canShow, covered, announced != generation else { return }
    let current = generation
    announced = current
    bridge?.invokeMethod("visible", arguments: current) { [weak self] response in
      guard let self, self.announced == current, response == nil else { return }
      self.acceptingFrame = true
    }
  }

  private func ready(_ arg: Any?, _ reply: @escaping FlutterResult) {
    if announced == nil { announce() }
    let current = generation
    let matches = arg == nil ? (generation == 0 || acceptingFrame) : (arg as? Int64) == current
    guard matches, announced == current, canShow else { reply(false); return }
    if !covered { reply(true); return }
    DispatchQueue.main.async { [weak self] in
      guard let self, self.canShow, self.generation == current else { reply(false); return }
      self.curtain.removeFromSuperview()
      self.contentView?.setAccessibilityChildren(nil)
      self.covered = false
      self.makeFirstResponder(self.contentViewController?.view)
      self.watchPaste()
      reply(true)
    }
  }

  override func sendEvent(_ event: NSEvent) {
    if covered && event.type == .keyDown && !event.modifierFlags.contains(.command) { return }
    super.sendEvent(event)
  }

  @objc private func hideApp() { obscure("hidden") }
  @objc private func showApp() { announce() }

  override func order(_ place: NSWindow.OrderingMode, relativeTo otherWin: Int) {
    if place == .out { cancelCallAccess() }
    if place == .out && bridge != nil && !parked && !quitting && announced != nil { obscure("hidden") }
    super.order(place, relativeTo: otherWin)
    if place != .out && bridge != nil { announce() }
  }

  func windowWillMiniaturize(_ notification: Notification) { obscure("minimized") }
  func windowDidDeminiaturize(_ notification: Notification) { announce() }
  func windowDidBecomeKey(_ notification: Notification) {
    announce()
    if !covered { watchPaste() }
  }
  func windowDidResignKey(_ notification: Notification) {
    cancelCallAccess()
    pasteClock?.invalidate()
    pasteClock = nil
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    parked = true
    obscure("closed")
    orderOut(nil)
    return false
  }

  @objc func restoreMain() {
    guard !quitting else { return }
    parked = false
    NSApp.unhide(nil)
    if isMiniaturized { deminiaturize(nil) }
    makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
    announce()
  }

  @objc func requestQuit() {
    guard !quitting else { return }
    quitting = true
    obscure("quit")
    // A detached Dart isolate must not make explicit quit impossible.
    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in self?.finishQuit() }
  }

  private func finishQuit() {
    guard !canTerminate else { return }
    if !quitting { quitting = true; cover() }
    canTerminate = true
    NSApp.terminate(nil)
  }

  @objc private func cancelCallAccess() {
    callAttempt?.finish(false)
  }

  @objc private func closeCallAccess() {
    callAccessClosed = true
    cancelCallAccess()
  }

  private func callAccess(_ argument: Any?, _ channel: FlutterMethodChannel, _ reply: @escaping FlutterResult) {
    guard #available(macOS 10.14, *), let input = argument as? String,
          callAttempt == nil, !callAccessClosed else { reply(false); return }
    let media: AVMediaType
    switch input {
    case "input": media = .audio
    case "camera": media = .video
    default: reply(false); return
    }
    let attempt = CallAttempt(self, channel, media, reply)
    callAttempt = attempt
    guard attempt.isCurrent else { attempt.finish(false); return }
    switch AVCaptureDevice.authorizationStatus(for: media) {
    case .authorized:
      attempt.finish(true)
    case .notDetermined:
      guard attempt.isCurrent else { attempt.finish(false); return }
      DispatchQueue.main.asyncAfter(deadline: attempt.deadline) { [weak attempt] in
        attempt?.finish(false)
      }
      AVCaptureDevice.requestAccess(for: media) { [weak attempt] granted in
        DispatchQueue.main.async { [weak attempt] in
          attempt?.finish(granted)
        }
      }
    default:
      attempt.finish(false)
    }
  }

  private func handle(_ call: FlutterMethodCall, _ reply: @escaping FlutterResult) {
    switch call.method {
    case "ready": ready(call.arguments, reply)
    case "quit":
      closeCallAccess()
      reply(true)
      DispatchQueue.main.async { [weak self] in self?.finishQuit() }
    case "getStartup", "startup": startup(call, reply)
    case "paste":
      guard canShow, isKeyWindow, !covered, let bytes = image(.general) else { reply(nil); return }
      reply(FlutterStandardTypedData(bytes: bytes))
    default: reply(FlutterMethodNotImplemented)
    }
  }

  private func startup(_ call: FlutterMethodCall, _ reply: FlutterResult) {
    guard #available(macOS 13.0, *) else { reply(FlutterMethodNotImplemented); return }
    let service = SMAppService.mainApp
    if call.method == "getStartup" { reply(service.status == .enabled); return }
    guard canShow, !covered, let enable = call.arguments as? Bool else { reply(false); return }
    do {
      if enable && service.status == .notRegistered { try service.register() }
      if !enable && (service.status == .enabled || service.status == .requiresApproval) { try service.unregister() }
      reply(service.status == (enable ? .enabled : .notRegistered))
    } catch { reply(false) }
  }

  private func watchPaste() {
    guard canShow, !covered, isKeyWindow else { return }
    pasteClock?.invalidate()
    lastChange = -1
    updatePaste()
    pasteClock = Timer.scheduledTimer(withTimeInterval: 0.6, repeats: true) { [weak self] _ in
      self?.updatePaste()
    }
  }

  private func updatePaste() {
    guard canShow, !covered, isKeyWindow else { return }
    let board = NSPasteboard.general
    guard board.changeCount != lastChange else { return }
    lastChange = board.changeCount
    bridge?.invokeMethod("pasteReady", arguments: board.availableType(from: [.png, .tiff]) != nil)
  }

  private func image(_ board: NSPasteboard) -> Data? {
    guard let kind = board.availableType(from: [.png, .tiff]), let data = board.data(forType: kind),
          !data.isEmpty, data.count <= limit,
          let source = CGImageSourceCreateWithData(data as CFData, nil),
          let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
          let w = props[kCGImagePropertyPixelWidth] as? Int, let h = props[kCGImagePropertyPixelHeight] as? Int,
          w > 0, h > 0, w <= 16_000_000 / h else { return nil }
    if kind == .png { return data }
    guard let bitmap = NSBitmapImageRep(data: data),
          let png = bitmap.representation(using: .png, properties: [:]), png.count <= limit else { return nil }
    return png
  }

  func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
    canShow && !covered && sender.draggingSourceOperationMask.contains(.copy) ? .copy : []
  }

  func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
    guard canShow, !covered else { return false }
    let board = sender.draggingPasteboard
    if let files = board.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL], !files.isEmpty {
      guard files.count <= 64, files.allSatisfy({ $0.isFileURL && ($0.host ?? "").isEmpty && !$0.hasDirectoryPath }) else { return false }
      bridge?.invokeMethod("drop", arguments: files.map { $0.path })
      return true
    }
    guard let bytes = image(board) else { return false }
    bridge?.invokeMethod("pasteImage", arguments: FlutterStandardTypedData(bytes: bytes))
    return true
  }
}
