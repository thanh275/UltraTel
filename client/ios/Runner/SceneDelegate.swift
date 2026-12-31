import AVFoundation
import Contacts
import CryptoKit
import Flutter
import Foundation
import LocalAuthentication
import Security
import UIKit
import UniformTypeIdentifiers

private final class ContactsReader {
  private let lock = NSLock()
  private var cancelled = false

  func cancel() {
    lock.lock()
    cancelled = true
    lock.unlock()
  }

  private var stopped: Bool {
    lock.lock()
    defer { lock.unlock() }
    return cancelled
  }

  static func permitted() -> Bool {
    let status = CNContactStore.authorizationStatus(for: .contacts)
    if status == .authorized { return true }
    if #available(iOS 18.0, *) {
      return status == .limited
    }
    return false
  }

  private static func number(_ value: String) -> String? {
    guard value.utf8.first == 43 else { return nil }
    var digits = [UInt8]()
    for byte in value.utf8.dropFirst() {
      switch byte {
      case 48...57:
        guard digits.count < 15, !digits.isEmpty || byte != 48 else { return nil }
        digits.append(byte)
      case 32, 45, 46, 40, 41:
        continue
      default:
        return nil
      }
    }
    guard digits.count >= 6 else { return nil }
    return "+" + String(decoding: digits, as: UTF8.self)
  }

  func read() -> [String]? {
    guard !stopped, Self.permitted() else { return nil }
    let store = CNContactStore()
    let request = CNContactFetchRequest(keysToFetch: [CNContactPhoneNumbersKey as CNKeyDescriptor])
    var numbers = Set<String>()
    var overflow = false
    do {
      guard !stopped else { return nil }
      try store.enumerateContacts(with: request) { contact, stop in
        guard !self.stopped else { stop.pointee = true; return }
        for phone in contact.phoneNumbers {
          guard !self.stopped else { stop.pointee = true; return }
          if let number = Self.number(phone.value.stringValue) {
            if numbers.count == 5000 && !numbers.contains(number) {
              overflow = true
              stop.pointee = true
              return
            }
            numbers.insert(number)
          }
        }
      }
    } catch {
      return nil
    }
    guard !overflow, !stopped, Self.permitted() else { return nil }
    return numbers.sorted()
  }
}

private final class ContactsAttempt {
  let stamp: String
  let reader: ContactsReader?
  var reply: FlutterResult?
  var permission: Bool?
  var grantRevision: UInt64?
  var readFinished = false
  var numbers: [String]?

  init(stamp: String, reader: ContactsReader?, reply: @escaping FlutterResult) {
    self.stamp = stamp
    self.reader = reader
    self.reply = reply
  }

  func finish(_ value: Any?) {
    let callback = reply
    reply = nil
    callback?(value)
  }

  deinit {
    reader?.cancel()
    if let callback = reply {
      let asking = reader == nil
      DispatchQueue.main.async {
        if asking { callback(false) } else { callback(nil) }
      }
    }
  }
}

private final class CallAccessAttempt {
  let media: AVMediaType
  weak var window: UIWindow?
  weak var scene: UIScene?
  var reply: FlutterResult?
  var granted: Bool?
  let deadline = DispatchTime.now() + .seconds(60)

  init(media: AVMediaType, window: UIWindow, scene: UIScene, reply: @escaping FlutterResult) {
    self.media = media
    self.window = window
    self.scene = scene
    self.reply = reply
  }

  func finish(_ allowed: Bool) {
    let callback = reply
    reply = nil
    callback?(allowed)
  }

  deinit {
    if let callback = reply {
      DispatchQueue.main.async { callback(false) }
    }
  }
}

@MainActor
final class SceneDelegate: FlutterSceneDelegate, UIDropInteractionDelegate {
  private var bridge: FlutterMethodChannel?
  private var shield: SessionShield?
  private var revision: UInt64?
  private var pendingFrame = true
  private var acceptingFrame = false
  private var interactive = false
  private let imageLimit = 16 * 1024 * 1024
  private let contactsQueue = DispatchQueue(label: "app.ultratel.contacts")
  private var contactsAttempt: ContactsAttempt?
  private var callAccessAttempt: CallAccessAttempt?
  private var contactsActive = false
  private weak var contactsScene: UIScene?

  override func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
                      options connectionOptions: UIScene.ConnectionOptions) {
    invalidateCallAccess()
    invalidateContacts()
    contactsActive = false
    contactsScene = scene
    super.scene(scene, willConnectTo: session, options: connectionOptions)
    guard let window else { return }
    shield = SessionShield(window: window) { [weak self] in
      self?.interactive = false
      self?.revision = nil
      self?.acceptingFrame = false
    }
    guard let flutter = window.rootViewController as? FlutterViewController else { return }
    bridge = FlutterMethodChannel(name: "app.ultratel/window", binaryMessenger: flutter.binaryMessenger)
    bridge?.setMethodCallHandler { [weak self, weak channel = bridge, weak window] call, reply in
      if call.method == "callAccess" {
        guard let self, let channel, self.bridge === channel, let window, self.window === window else {
          reply(false)
          return
        }
        self.handleCallAccess(call, reply)
        return
      }
      guard let self else { reply(FlutterMethodNotImplemented); return }
      self.handle(call, reply)
    }
    flutter.view.addInteraction(UIDropInteraction(delegate: self))
    NotificationCenter.default.addObserver(self, selector: #selector(screenLocked),
      name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
    NotificationCenter.default.addObserver(self, selector: #selector(dataAvailable),
      name: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil)
  }

  override func sceneWillResignActive(_ scene: UIScene) {
    // A system sheet is not by itself a background or lock event.
    contactsActive = false
    if let attempt = contactsAttempt, attempt.reader != nil || attempt.grantRevision != nil {
      invalidateContacts()
    }
    shield?.sceneWillResignActive()
    super.sceneWillResignActive(scene)
  }

  override func sceneDidEnterBackground(_ scene: UIScene) {
    contactsActive = false
    invalidateCallAccess()
    invalidateContacts()
    shield?.sceneDidEnterBackground()
    pendingFrame = true
    bridge?.invokeMethod("hidden", arguments: nil)
    super.sceneDidEnterBackground(scene)
  }

  @objc private func screenLocked() {
    invalidateCallAccess()
    invalidateContacts()
    shield?.sceneWillResignActive()
    pendingFrame = true
    bridge?.invokeMethod("screenLock", arguments: nil)
  }

  @objc private func dataAvailable() {
    if window?.windowScene?.activationState == .foregroundActive && revision == nil { resume() }
  }

  override func sceneDidBecomeActive(_ scene: UIScene) {
    super.sceneDidBecomeActive(scene)
    contactsActive = scene === contactsScene
    resume()
  }

  private func resume() {
    guard UIApplication.shared.isProtectedDataAvailable, let current = shield?.sceneDidBecomeActive() else { return }
    revision = current
    if !pendingFrame { reveal(current); return }
    // A successful round trip orders an unnumbered ready after the cover notification.
    bridge?.invokeMethod("visible", arguments: Int64(current)) { [weak self] response in
      guard let self, self.revision == current, response == nil else { return }
      self.acceptingFrame = true
    }
  }

  private func reveal(_ current: UInt64) {
    guard current == revision, window?.windowScene?.activationState == .foregroundActive,
          UIApplication.shared.isProtectedDataAvailable else { return }
    shield?.lockScreenDidRender(revision: current)
    pendingFrame = false
    interactive = true
    deliverContacts()
    deliverCallAccess()
  }

  private var callAccessReady: Bool {
    guard contactsReady, let window, window.isKeyWindow, !window.isHidden,
          window.alpha > 0, window.isUserInteractionEnabled,
          let flutter = window.rootViewController as? FlutterViewController,
          flutter.presentedViewController == nil, let view = flutter.viewIfLoaded,
          view.window === window, !view.isHidden, view.alpha > 0,
          view.isUserInteractionEnabled else { return false }
    return true
  }

  private func invalidateCallAccess() {
    guard let attempt = callAccessAttempt else { return }
    callAccessAttempt = nil
    attempt.finish(false)
  }

  private func deliverCallAccess() {
    guard let attempt = callAccessAttempt else { return }
    guard let scene = attempt.scene, scene === contactsScene,
          let window = attempt.window, window === self.window, window.windowScene === scene,
          bridge != nil, UIApplication.shared.isProtectedDataAvailable,
          scene.activationState != .background, scene.activationState != .unattached,
          DispatchTime.now() < attempt.deadline else {
      invalidateCallAccess()
      return
    }
    guard let granted = attempt.granted else { return }
    guard contactsActive, scene.activationState == .foregroundActive,
          interactive, !pendingFrame, revision != nil else { return }
    guard callAccessReady else { invalidateCallAccess(); return }
    let allowed = granted && AVCaptureDevice.authorizationStatus(for: attempt.media) == .authorized
    guard callAccessAttempt === attempt else { return }
    callAccessAttempt = nil
    attempt.finish(allowed && callAccessReady && window === self.window &&
      scene === contactsScene && DispatchTime.now() < attempt.deadline)
  }

  private func handleCallAccess(_ call: FlutterMethodCall, _ reply: @escaping FlutterResult) {
    guard let input = call.arguments as? String else { reply(false); return }
    let media: AVMediaType
    switch input {
    case "input": media = .audio
    case "camera": media = .video
    default: reply(false); return
    }
    guard callAccessAttempt == nil, contactsAttempt == nil, callAccessReady,
          let window, let scene = contactsScene else { reply(false); return }
    let attempt = CallAccessAttempt(media: media, window: window, scene: scene, reply: reply)
    callAccessAttempt = attempt
    let status = AVCaptureDevice.authorizationStatus(for: media)
    guard callAccessAttempt === attempt else { return }
    guard callAccessReady, window === self.window, scene === contactsScene else {
      invalidateCallAccess()
      return
    }
    if status != .notDetermined {
      attempt.granted = status == .authorized
      deliverCallAccess()
      return
    }
    DispatchQueue.main.asyncAfter(deadline: attempt.deadline) { [weak self, weak attempt] in
      guard let self, let attempt, self.callAccessAttempt === attempt else { return }
      self.invalidateCallAccess()
    }
    AVCaptureDevice.requestAccess(for: media) { [weak self, weak attempt] granted in
      DispatchQueue.main.async {
        guard let self, let attempt, self.callAccessAttempt === attempt else { return }
        attempt.granted = granted
        self.deliverCallAccess()
      }
    }
  }

  private var contactsReady: Bool {
    guard let scene = contactsScene else { return false }
    return contactsActive && interactive && !pendingFrame && revision != nil &&
      bridge != nil && window?.windowScene === scene &&
      scene.activationState == .foregroundActive && UIApplication.shared.isProtectedDataAvailable
  }

  private func invalidateContacts() {
    guard let attempt = contactsAttempt else { return }
    contactsAttempt = nil
    attempt.reader?.cancel()
    if attempt.reader == nil { attempt.finish(false) } else { attempt.finish(nil) }
  }

  private func deliverContacts() {
    guard let attempt = contactsAttempt, attempt.reply != nil else { return }
    guard let scene = contactsScene, window?.windowScene === scene, bridge != nil,
          UIApplication.shared.isProtectedDataAvailable,
          scene.activationState != .background, scene.activationState != .unattached else {
      invalidateContacts()
      return
    }
    if attempt.reader != nil {
      guard attempt.readFinished else { return }
      let permitted = ContactsReader.permitted()
      guard contactsAttempt === attempt else { return }
      guard contactsReady, let current = revision, attempt.grantRevision == current else {
        invalidateContacts()
        return
      }
      contactsAttempt = nil
      attempt.finish(permitted ? attempt.numbers : nil)
    } else if let granted = attempt.permission {
      guard contactsReady else { return }
      let allowed = granted && ContactsReader.permitted()
      guard contactsAttempt === attempt, contactsReady, let current = revision else { return }
      if allowed { attempt.grantRevision = current } else { contactsAttempt = nil }
      attempt.finish(allowed)
    }
  }

  private func handleContacts(_ call: FlutterMethodCall, _ reply: @escaping FlutterResult) {
    guard let stamp = call.arguments as? String, stamp.utf8.count == 32,
          stamp.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
      if call.method == "contactsRead" { reply(nil) } else { reply(call.method == "contactsStop") }
      return
    }
    if call.method == "contactsStop" {
      if contactsAttempt?.stamp == stamp { invalidateContacts() }
      reply(true)
      return
    }
    if call.method == "contactsAsk" {
      guard contactsReady, contactsAttempt == nil, callAccessAttempt == nil else { reply(false); return }
      let attempt = ContactsAttempt(stamp: stamp, reader: nil, reply: reply)
      contactsAttempt = attempt
      if CNContactStore.authorizationStatus(for: .contacts) == .notDetermined {
        guard contactsAttempt === attempt else { return }
        guard contactsReady else { invalidateContacts(); return }
        CNContactStore().requestAccess(for: .contacts) { [weak self, weak attempt] granted, error in
          DispatchQueue.main.async {
            guard let self = self, let attempt = attempt,
                  self.contactsAttempt === attempt, attempt.reply != nil else { return }
            attempt.permission = granted && error == nil
            self.deliverContacts()
          }
        }
      } else {
        attempt.permission = ContactsReader.permitted()
        deliverContacts()
      }
      return
    }
    guard let grant = contactsAttempt, grant.stamp == stamp, grant.reader == nil,
          grant.reply == nil, grant.permission == true else { reply(nil); return }
    guard contactsReady, let current = revision, grant.grantRevision == current,
          ContactsReader.permitted(), contactsAttempt === grant,
          contactsReady, revision == current else {
      if contactsAttempt === grant { invalidateContacts() }
      reply(nil)
      return
    }
    let reader = ContactsReader()
    let attempt = ContactsAttempt(stamp: stamp, reader: reader, reply: reply)
    attempt.grantRevision = current
    contactsAttempt = attempt
    contactsQueue.async { [weak self, weak attempt] in
      let numbers = reader.read()
      DispatchQueue.main.async {
        guard let self = self, let attempt = attempt, self.contactsAttempt === attempt,
              !attempt.readFinished else { return }
        attempt.numbers = numbers
        attempt.readFinished = true
        self.deliverContacts()
      }
    }
  }

  private func handle(_ call: FlutterMethodCall, _ reply: @escaping FlutterResult) {
    switch call.method {
    case "contactsAsk", "contactsRead", "contactsStop":
      handleContacts(call, reply)
    case "ready":
      guard let current = revision,
            call.arguments == nil ? acceptingFrame : (call.arguments as? Int64) == Int64(current)
      else { reply(false); return }
      DispatchQueue.main.async { [weak self] in
        self?.reveal(current)
        reply(self?.interactive == true && self?.revision == current)
      }
    case "paste":
      guard interactive else { reply(nil); return }
      let board = UIPasteboard.general
      let bytes = board.data(forPasteboardType: UTType.png.identifier) ?? board.data(forPasteboardType: UTType.jpeg.identifier)
      guard let bytes, interactive, !bytes.isEmpty, bytes.count <= imageLimit else { reply(nil); return }
      reply(FlutterStandardTypedData(bytes: bytes))
    default: reply(FlutterMethodNotImplemented)
    }
  }

  func dropInteraction(_ interaction: UIDropInteraction, canHandle session: UIDropSession) -> Bool {
    interactive && session.items.count == 1 && session.hasItemsConforming(toTypeIdentifiers: [UTType.png.identifier, UTType.jpeg.identifier])
  }

  func dropInteraction(_ interaction: UIDropInteraction, sessionDidUpdate session: UIDropSession) -> UIDropProposal {
    UIDropProposal(operation: interactive ? .copy : .cancel)
  }

  func dropInteraction(_ interaction: UIDropInteraction, performDrop session: UIDropSession) {
    guard interactive, let current = revision, session.items.count == 1,
          let provider = session.items.first?.itemProvider,
          let type = [UTType.png, .jpeg].first(where: { provider.hasItemConformingToTypeIdentifier($0.identifier) }) else { return }
    provider.loadDataRepresentation(forTypeIdentifier: type.identifier) { [weak self] bytes, _ in
      DispatchQueue.main.async {
        guard let self, self.interactive, self.revision == current,
              let bytes, !bytes.isEmpty, bytes.count <= self.imageLimit else { return }
        self.bridge?.invokeMethod("pasteImage", arguments: FlutterStandardTypedData(bytes: bytes))
      }
    }
  }

  override func sceneDidDisconnect(_ scene: UIScene) {
    contactsActive = false
    contactsScene = nil
    invalidateCallAccess()
    invalidateContacts()
    shield?.sceneDidEnterBackground()
    pendingFrame = true
    bridge?.invokeMethod("closed", arguments: nil)
    bridge?.setMethodCallHandler(nil)
    bridge = nil
    NotificationCenter.default.removeObserver(self)
    super.sceneDidDisconnect(scene)
  }
}

// In-process CAS assumes exclusive app access through DeviceBox, with no
// extension sharing. It does not replace server monotonic authorization.
final class DeviceBox {
  private enum Failure: Error { case unavailable }
  private static let lock = NSLock()
  private static let service = "app.ultratel.box.v1"

  private func query(_ slot: String) throws -> [String: Any] {
    switch slot {
    case "catalog", "session", "restart", "private", "proof", "mls", "entry": break
    default: throw Failure.unavailable
    }
    let context = LAContext()
    context.interactionNotAllowed = true
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.service,
      kSecAttrAccount as String: slot,
      kSecAttrSynchronizable as String: false,
      kSecUseAuthenticationContext as String: context
    ]
  }

  private func readLocked(_ base: [String: Any]) throws -> Data? {
    var request = base
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    request[kSecReturnAttributes as String] = true
    request[kSecReturnData as String] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess,
          let item = result as? [String: Any],
          item[kSecAttrService as String] as? String == Self.service,
          item[kSecAttrAccount as String] as? String == base[kSecAttrAccount as String] as? String,
          item[kSecAttrSynchronizable as String] as? Bool == false,
          item[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String,
          let data = item[kSecValueData as String] as? Data,
          (1...8192).contains(data.count) else { throw Failure.unavailable }
    if base[kSecAttrAccount as String] as? String == "mls" {
      _ = try MlsBox.name(data)
    }
    return data
  }

  func read(_ slot: String) throws -> Data? {
    guard slot != "entry" else { throw Failure.unavailable }
    return try readSlot(slot)
  }

  fileprivate func readEntry(_ access: AnyObject) throws -> Data? {
    guard EntryRecord.holds(access) else { throw Failure.unavailable }
    return try readSlot("entry")
  }

  private func readSlot(_ slot: String) throws -> Data? {
    Self.lock.lock()
    defer { Self.lock.unlock() }
    return try readLocked(query(slot))
  }

  func swap(_ slot: String, expected: Data?, next: Data?) throws -> Bool {
    guard slot != "entry" else { throw Failure.unavailable }
    return try swapSlot(slot, expected: expected, next: next)
  }

  fileprivate func swapEntry(_ access: AnyObject, expected: Data?, next: Data) throws -> Bool {
    guard EntryRecord.holds(access) else { throw Failure.unavailable }
    return try swapSlot("entry", expected: expected, next: next)
  }

  private func swapSlot(_ slot: String, expected: Data?, next: Data?) throws -> Bool {
    Self.lock.lock()
    defer { Self.lock.unlock() }
    let base = try query(slot)
    guard expected != next,
          expected.map({ (1...8192).contains($0.count) }) ?? true,
          next.map({ (1...8192).contains($0.count) }) ?? true else {
      throw Failure.unavailable
    }
    if slot == "mls" {
      if let expected { _ = try MlsBox.name(expected) }
      if let next { _ = try MlsBox.name(next) }
    }
    guard try readLocked(base) == expected else { return false }

    let status: OSStatus
    if let next {
      if expected == nil {
        var item = base
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        item[kSecValueData as String] = next
        status = SecItemAdd(item as CFDictionary, nil)
      } else {
        let changes = [kSecValueData as String: next]
        status = SecItemUpdate(base as CFDictionary, changes as CFDictionary)
      }
    } else {
      status = SecItemDelete(base as CFDictionary)
    }
    guard status == errSecSuccess, try readLocked(base) == next else {
      throw Failure.unavailable
    }
    return true
  }
}

// Trusted native staging code supplies independent pins and checks origin and build.
// External release authorization remains required. Local storage alone cannot
// enforce remote revocation.
final class CatalogSeal {
  private enum Failure: Error { case rejected }
  private let key: Curve25519.Signing.PublicKey
  private let digest: Data
  private let platform: String
  private let build: String
  private let origin: String
  private let box = DeviceBox()

  init(key: Data, digest: Data, platform: String, build: String, origin: String) throws {
    guard key.count == 32, key.contains(where: { $0 != 0 }),
          digest.count == 32, digest.contains(where: { $0 != 0 }),
          platform == "IP" || platform == "PA", !origin.isEmpty,
          let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
          let number = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
          build.utf8.elementsEqual("0.5.0+5".utf8),
          version.utf8.elementsEqual("0.5.0".utf8), number.utf8.elementsEqual("5".utf8) else {
      throw Failure.rejected
    }
    self.key = try Curve25519.Signing.PublicKey(rawRepresentation: key)
    self.digest = digest
    self.platform = platform
    self.build = build
    self.origin = origin
  }

  private static func decimal(_ text: String) -> UInt64? {
    guard let value = UInt64(text), value > 0, value <= 9007199254740991,
          text.utf8.elementsEqual(String(value).utf8) else { return nil }
    return value
  }

  func commit(_ body: Data, signature: Data, now: Date) throws -> Data {
    guard (1...8192).contains(body.count), signature.count == 64,
          key.isValidSignature(signature, for: body),
          Data(SHA256.hash(data: body)) == digest else { throw Failure.rejected }

    // Dictionary decoding can collapse duplicate keys. Count member separators
    // outside strings as well, since every permitted value is a string.
    var quoted = false
    var escaped = false
    var separators = 0
    for byte in body {
      if escaped { escaped = false; continue }
      if quoted && byte == 92 { escaped = true; continue }
      if byte == 34 { quoted.toggle() }
      if !quoted && byte == 44 { separators += 1 }
    }
    guard separators == 7, !quoted, !body.contains(0),
          let fields = try? JSONDecoder().decode([String: String].self, from: body),
          Set(fields.keys) == Set(["domain", "environment", "platform", "build", "origin", "revision", "from", "until"]),
          fields["domain"] == "ultratel.client.v1", fields["environment"] == "staging",
          fields["platform"] == platform,
          fields["build"]?.utf8.elementsEqual(build.utf8) == true,
          fields["origin"]?.utf8.elementsEqual(origin.utf8) == true,
          let edition = fields["revision"], let revision = Self.decimal(edition),
          let start = fields["from"], let from = Self.decimal(start),
          let end = fields["until"], let until = Self.decimal(end),
          until > from, until - from <= 86400,
          now.timeIntervalSince1970.isFinite,
          now.timeIntervalSince1970 >= Double(from),
          now.timeIntervalSince1970 < Double(until) else { throw Failure.rejected }

    let hex = digest.map { String(format: "%02x", $0) }.joined()
    let next = Data((edition + "." + hex).utf8)
    let prior = try box.read("catalog")
    if let prior {
      guard let record = String(data: prior, encoding: .utf8) else { throw Failure.rejected }
      let parts = record.split(separator: ".", omittingEmptySubsequences: false)
      guard parts.count == 2, let previous = Self.decimal(String(parts[0])),
            parts[1].utf8.count == 64,
            parts[1].utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
            parts[1].utf8.contains(where: { $0 != 48 }),
            previous < revision || (previous == revision && prior == next) else {
        throw Failure.rejected
      }
    }
    if prior != next {
      guard try box.swap("catalog", expected: prior, next: next) else { throw Failure.rejected }
    }
    guard try box.read("catalog") == next else { throw Failure.rejected }
    return body
  }
}

// Exclusive to one app process. Crashes can leave unreferenced ciphertext.
// Buffer wiping is best effort because Swift and framework copies may persist.
final class MlsBox {
  private enum Failure: Error { case unavailable }
  private static let lock = NSLock()
  private static let limit = 32 * 1024 * 1024
  private static let aad = Data("app.ultratel.mls.v1".utf8)
  private let box = DeviceBox()
  private let files = FileManager.default

  // Version byte, canonical UUID text, then exactly 32 key bytes.
  fileprivate static func name(_ descriptor: Data) throws -> String {
    guard descriptor.count == 69, descriptor.first == 1,
          let text = String(data: descriptor.dropFirst().prefix(36), encoding: .ascii),
          let id = UUID(uuidString: text), id.uuidString == text else {
      throw Failure.unavailable
    }
    return text
  }

  private static func wipe(_ data: inout Data?) {
    if let count = data?.count {
      data?.resetBytes(in: 0..<count)
      data = nil
    }
  }

  private func directory() throws -> URL {
    let support = try files.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                appropriateFor: nil, create: true)
    guard try files.attributesOfItem(atPath: support.path)[.type] as? FileAttributeType == .typeDirectory else {
      throw Failure.unavailable
    }
    var folder = support.appendingPathComponent("MlsBox.v1", isDirectory: true)
    if !files.fileExists(atPath: folder.path) {
      try files.createDirectory(at: folder, withIntermediateDirectories: false,
                                attributes: [.protectionKey: FileProtectionType.complete])
    }
    guard try files.attributesOfItem(atPath: folder.path)[.type] as? FileAttributeType == .typeDirectory else {
      throw Failure.unavailable
    }
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try folder.setResourceValues(values)
    guard try folder.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true else {
      throw Failure.unavailable
    }
    return folder
  }

  private func size(_ url: URL) throws -> Int {
    let attributes = try files.attributesOfItem(atPath: url.path)
    guard attributes[.type] as? FileAttributeType == .typeRegular,
          let length = attributes[.size] as? NSNumber,
          (29...(Self.limit + 28)).contains(length.intValue) else {
      throw Failure.unavailable
    }
    return length.intValue
  }

  private func ciphertext(_ url: URL) throws -> Data {
    let length = try size(url)
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    guard let bytes = try handle.read(upToCount: length + 1), bytes.count == length,
          try size(url) == length else { throw Failure.unavailable }
    return bytes
  }

  private func open(_ descriptor: Data) throws -> Data {
    let name = try Self.name(descriptor)
    let url = try directory().appendingPathComponent(name, isDirectory: false)
    let sealed = try AES.GCM.SealedBox(combined: ciphertext(url))
    var raw = Data(descriptor.suffix(32))
    defer { raw.resetBytes(in: 0..<raw.count) }
    let key = SymmetricKey(data: raw)
    var plain = try AES.GCM.open(sealed, using: key, authenticating: Self.aad)
    var keep = false
    defer { if !keep { plain.resetBytes(in: 0..<plain.count) } }
    guard (1...Self.limit).contains(plain.count),
          try box.read("mls") == descriptor else { throw Failure.unavailable }
    keep = true
    return plain
  }

  func read() throws -> Data? {
    Self.lock.lock()
    defer { Self.lock.unlock() }
    var descriptor = try box.read("mls")
    defer { Self.wipe(&descriptor) }
    guard let descriptor else { return nil }
    return try open(descriptor)
  }

  func swap(expected: Data?, next: Data?) throws -> Bool {
    Self.lock.lock()
    defer { Self.lock.unlock() }
    guard expected != next,
          expected.map({ (1...Self.limit).contains($0.count) }) ?? true,
          next.map({ (1...Self.limit).contains($0.count) }) ?? true else {
      throw Failure.unavailable
    }
    var prior = try box.read("mls")
    defer { Self.wipe(&prior) }
    var current = try prior.map { try open($0) }
    defer { Self.wipe(&current) }
    guard current == expected else { return false }
    Self.wipe(&current)

    let folder = try directory()
    let oldURL = try prior.map {
      folder.appendingPathComponent(try Self.name($0), isDirectory: false)
    }
    var replacement: Data?
    defer { Self.wipe(&replacement) }
    var newURL: URL?
    if let next {
      let key = SymmetricKey(size: .bits256)
      let sealed = try AES.GCM.seal(next, using: key, authenticating: Self.aad)
      guard let bytes = sealed.combined, bytes.count == next.count + 28 else {
        throw Failure.unavailable
      }
      var descriptor = Data([1])
      defer { descriptor.resetBytes(in: 0..<descriptor.count) }
      descriptor.append(contentsOf: UUID().uuidString.utf8)
      key.withUnsafeBytes { descriptor.append(contentsOf: $0) }
      let url = folder.appendingPathComponent(try Self.name(descriptor), isDirectory: false)
      guard url != oldURL else { throw Failure.unavailable }
      try bytes.write(to: url, options: [.completeFileProtection, .withoutOverwriting])
      do {
        guard try size(url) == bytes.count else { throw Failure.unavailable }
        let handle = try FileHandle(forWritingTo: url)
        do {
          try handle.synchronize()
          try handle.close()
        } catch {
          try? handle.close()
          throw error
        }
        guard try ciphertext(url) == bytes else { throw Failure.unavailable }
      } catch {
        try? files.removeItem(at: url)
        throw error
      }
      replacement = descriptor
      newURL = url
    }

    // A thrown CAS may already have committed. Retain its file on ambiguity.
    guard try box.swap("mls", expected: prior, next: replacement) else {
      if let newURL { try? files.removeItem(at: newURL) }
      return false
    }
    guard try box.read("mls") == replacement else { throw Failure.unavailable }
    if let oldURL { try? files.removeItem(at: oldURL) }
    return true
  }
}

final class DeviceProof {
  private enum Failure: Error { case unavailable }
  private typealias Key = SecureEnclave.P256.Signing.PrivateKey
  private static let lock = NSLock()
  private static let entryOps: Set<String> = [
    "startAuth", "sendOTP", "checkOTP", "register", "createQR", "approveQR",
    "claimQR", "cancelAuth", "unlock", "restart", "beginEdit", "changeIdentity",
    "refreshLocked", "restartAccount"
  ]
  private static let sessionMethods: Set<String> = ["GET", "POST", "PATCH", "PUT", "DELETE"]
  private let box = DeviceBox()
  private let current: () -> Bool
  private let utcSeconds: () -> Int64
  private let expected: Data?

  init(current: @escaping () -> Bool, utcSeconds: @escaping () -> Int64,
       expectedPoint: Data?) throws {
    if let point = expectedPoint {
      guard point.count == 65, point.first == 4 else { throw Failure.unavailable }
      _ = try P256.Signing.PublicKey(x963Representation: point)
    }
    self.current = current
    self.utcSeconds = utcSeconds
    self.expected = expectedPoint
  }

  private func requireLive() throws {
    guard current(), SecureEnclave.isAvailable else { throw Failure.unavailable }
  }

  private func guarded<T>(_ action: () throws -> T) throws -> T {
    Self.lock.lock()
    defer { Self.lock.unlock() }
    do {
      try requireLive()
      let result = try action()
      try requireLive()
      return result
    } catch {
      throw Failure.unavailable
    }
  }

  private static func wipe(_ data: inout Data) {
    let range = data.startIndex..<data.endIndex
    data.resetBytes(in: range)
  }

  private func checkedKey(_ blob: Data) throws -> (Key, Data) {
    try requireLive()
    let key = try Key(dataRepresentation: blob)
    try requireLive()
    let point = key.publicKey.x963Representation
    try requireLive()
    guard point.count == 65, point.first == 4,
          expected.map({ $0 == point }) ?? true else { throw Failure.unavailable }
    return (key, point)
  }

  func provision() throws -> Data {
    try guarded {
      if var existing = try box.read("proof") {
        defer { Self.wipe(&existing) }
        return try checkedKey(existing).1
      }
      try requireLive()
      guard expected == nil,
            let access = SecAccessControlCreateWithFlags(
              nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .privateKeyUsage, nil
            ) else { throw Failure.unavailable }
      try requireLive()
      let key = try Key(accessControl: access)
      try requireLive()
      var blob = key.dataRepresentation
      defer { Self.wipe(&blob) }
      try requireLive()
      let point = key.publicKey.x963Representation
      try requireLive()
      guard point.count == 65, point.first == 4,
            try box.swap("proof", expected: nil, next: blob) else { throw Failure.unavailable }
      try requireLive()
      guard var stored = try box.read("proof") else { throw Failure.unavailable }
      defer { Self.wipe(&stored) }
      try requireLive()
      guard stored == blob else { throw Failure.unavailable }
      let verified = try checkedKey(stored).1
      guard verified == point else { throw Failure.unavailable }
      return verified
    }
  }

  private static func header(_ value: String, limit: Int) throws {
    guard (1...limit).contains(value.utf8.count),
          value.utf8.allSatisfy({ (33...126).contains($0) && $0 != 44 }) else {
      throw Failure.unavailable
    }
  }

  private static func target(_ uri: String) throws {
    guard (1...8192).contains(uri.utf8.count),
          uri.utf8.allSatisfy({ (33...126).contains($0) }),
          uri.hasPrefix("https://"),
          let parts = URLComponents(string: uri), parts.scheme == "https",
          parts.user == nil, parts.password == nil, parts.fragment == nil,
          let host = parts.host, !host.isEmpty,
          let url = parts.url, url.absoluteString.utf8.elementsEqual(uri.utf8),
          parts.string?.utf8.elementsEqual(uri.utf8) == true else {
      throw Failure.unavailable
    }
    let authority = uri.dropFirst(8).prefix { $0 != "/" && $0 != "?" }
    guard !authority.isEmpty, !authority.hasSuffix(":"),
          !authority.contains("@"), !authority.contains("%"),
          !authority.contains("\\"),
          parts.port.map({ (1...65535).contains($0) }) ?? true else {
      throw Failure.unavailable
    }
    let portSuffix: Substring
    if authority.first == "[" {
      guard let end = authority.firstIndex(of: "]"),
            authority[..<end].contains(":"),
            authority.dropFirst().prefix(while: { $0 != "]" }).allSatisfy({
              $0.isHexDigit || $0 == ":" || $0 == "."
            }) else { throw Failure.unavailable }
      portSuffix = authority[authority.index(after: end)...]
    } else {
      let name = authority.prefix { $0 != ":" }
      guard !name.isEmpty, name.utf8.elementsEqual(host.utf8) else {
        throw Failure.unavailable
      }
      let domain = name.last == "." ? name.dropLast() : name
      let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
      guard !labels.isEmpty, labels.allSatisfy({ label in
        !label.isEmpty && label.first != "-" && label.last != "-" &&
          label.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
            (97...122).contains($0) || $0 == 45 })
      }) else { throw Failure.unavailable }
      if labels.count > 1, let last = labels.last, let first = last.first, first.isNumber {
        guard labels.count == 4, labels.allSatisfy({ UInt8($0) != nil }) else {
          throw Failure.unavailable
        }
      }
      portSuffix = authority.dropFirst(name.count)
    }
    if !portSuffix.isEmpty {
      let digits = portSuffix.dropFirst()
      guard portSuffix.first == ":", !digits.isEmpty,
            digits.utf8.allSatisfy({ (48...57).contains($0) }),
            let port = Int(digits), (1...65535).contains(port), parts.port == port else {
        throw Failure.unavailable
      }
    }
  }

  private static func field(_ bytes: Data, into input: inout Data) {
    var length = UInt32(bytes.count).bigEndian
    withUnsafeBytes(of: &length) { input.append(contentsOf: $0) }
    input.append(bytes)
  }

  private static func field(_ text: String, into input: inout Data) {
    var bytes = Data(text.utf8)
    defer { wipe(&bytes) }
    field(bytes, into: &input)
  }

  private static func hashedField(_ text: String, into input: inout Data) {
    var bytes = Data(text.utf8)
    defer { wipe(&bytes) }
    var digest = Data(SHA256.hash(data: bytes))
    defer { wipe(&digest) }
    field(digest, into: &input)
  }

  private static func encode(_ bytes: Data) -> String {
    bytes.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  func sign(family: String, operation: String, method: String, uri: String,
            idempotencyKey: String, body: String, bearer: String? = nil,
            flow: String? = nil, receipt: String? = nil) throws -> String {
    try guarded {
      guard expected != nil, operation.utf8.count <= 64,
            family.utf8.allSatisfy({ (33...126).contains($0) }),
            operation.utf8.allSatisfy({ (33...126).contains($0) }),
            method.utf8.allSatisfy({ (65...90).contains($0) }),
            body.utf8.count <= 4 * 1024 * 1024 else { throw Failure.unavailable }
      switch family {
      case "entry":
        guard Self.entryOps.contains(operation),
              method == (operation == "changeIdentity" ? "PATCH" : "POST"),
              !idempotencyKey.isEmpty else { throw Failure.unavailable }
      case "session":
        guard operation.isEmpty, Self.sessionMethods.contains(method),
              bearer != nil, flow == nil, receipt == nil else { throw Failure.unavailable }
      default: throw Failure.unavailable
      }
      if !idempotencyKey.isEmpty { try Self.header(idempotencyKey, limit: 256) }
      if let bearer { try Self.header(bearer, limit: 8192) }
      if let flow { try Self.header(flow, limit: 8192) }
      if let receipt { try Self.header(receipt, limit: 8192) }
      try Self.target(uri)
      let seconds = utcSeconds()
      guard (1...253402300799).contains(seconds) else { throw Failure.unavailable }
      let unix = String(seconds)
      var nonce = Data(count: 32)
      defer { Self.wipe(&nonce) }
      let status = nonce.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) -> OSStatus in
        guard let address = buffer.baseAddress else { return errSecParam }
        return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
      }
      guard status == errSecSuccess else { throw Failure.unavailable }
      try requireLive()
      guard var blob = try box.read("proof") else { throw Failure.unavailable }
      defer { Self.wipe(&blob) }
      let (key, point) = try checkedKey(blob)
      var kid = Data(SHA256.hash(data: point))
      defer { Self.wipe(&kid) }
      var input = Data("UTDEVICE1".utf8)
      defer { Self.wipe(&input) }
      input.reserveCapacity(512 + uri.utf8.count + idempotencyKey.utf8.count)
      Self.field("staging", into: &input)
      Self.field(family, into: &input)
      Self.field(operation, into: &input)
      Self.field(method, into: &input)
      Self.field(uri, into: &input)
      Self.field(idempotencyKey, into: &input)
      Self.field(kid, into: &input)
      Self.field(nonce, into: &input)
      Self.field(unix, into: &input)
      Self.hashedField(body, into: &input)
      Self.hashedField(bearer ?? "", into: &input)
      Self.hashedField(flow ?? "", into: &input)
      Self.hashedField(receipt ?? "", into: &input)
      try requireLive()
      var signature = try key.signature(for: input).derRepresentation
      defer { Self.wipe(&signature) }
      try requireLive()
      guard (8...72).contains(signature.count), signature.first == 0x30 else {
        throw Failure.unavailable
      }
      return "utd1.\(Self.encode(kid)).\(Self.encode(nonce)).\(unix).\(Self.encode(signature))"
    }
  }
}

// Required compiled provider. Bind this exact owner by identity to the signed
// installed digest, IP build, origin, epoch and device key. Independently check
// current policy, permission, revocation, freshness and a signed monotonic head
// outside DeviceBox on every use. authorize never takes a local candidate head.
// Return the exact Request with each verified result. Its identity correlates
// this invocation only and cannot authenticate a head by itself.
//
// advance must atomically authenticate and spend the one-use permit for these
// exact old/new frames and this owner, verify the immutable sealed row and
// advance the independent head before returning its signed result. Never
// provision on missing evidence or retry an ambiguous write. revoke covers
// partial claims and fences uncertain writes until independently reconciled.
// Revoking an owner must never roll back its committed head.
protocol EntryRecordAuthority: AnyObject {
  func claim(owner: AnyObject, installation: Data, epoch: Int64) throws -> Bool
  func authorize(_ request: EntryRecord.Request) throws -> EntryRecord.VerifiedHead
  func advance(_ request: EntryRecord.Request, previous: Data?, next: Data) throws -> EntryRecord.VerifiedHead
  // The measured issuer authenticates URJ1, including the complete
  // associated data, ciphertext and purpose, under this exact live claim.
  // Append requires a unique reserved locator and a live one-use proposal.
  // Confirm checks its durable bytes. Read authenticates a committed ancestor
  // or this owner's unwithdrawn proposal without restoring any authority.
  // Verify the signed result independently. Request identity is correlation
  // only. Never accept a plaintext row or a key from this adapter.
  func journal(_ request: EntryRecord.JournalRequest) throws -> EntryRecord.VerifiedJournal
  func revoke(owner: AnyObject, uncertain: Bool) throws -> Bool
}

// In-process only. The protected anchor locates a separately durable sealed
// row. It never holds credentials. Exclusive single-process DeviceBox access
// is required and cannot replace independent signed rollback protection.
final class EntryRecord {
  // Never supply this storage identity to the provider or a platform channel.
  private final class Access: Sendable {}
  private static let access = Access()
  fileprivate static func holds(_ candidate: AnyObject) -> Bool { candidate === access }

  struct Snapshot {
    let revision: Int64
    let anchor: Data
  }

  enum Use { case open, read, live, advance, transition, confirm }

  final class Request {
    let owner: AnyObject
    let use: Use
    // Transition only. The independent authority must verify this exact
    // ciphertext commitment against its one-use publication decision.
    let journalDigest: Data?

    fileprivate init(owner: AnyObject, use: Use, journalDigest: Data? = nil) {
      self.owner = owner
      self.use = use
      self.journalDigest = journalDigest
    }
  }

  // A nil frame requires an explicit signed assertion of never provisioned
  // at revision zero. Failure to obtain a valid signed head must throw.
  struct VerifiedHead {
    let request: Request
    let platform: String
    let installation: Data
    // Full signed application-identifier, never a shared keychain group.
    let applicationIdentifier: String
    let epoch: Int64
    let revision: Int64
    let frame: Data?
  }

  private enum Failure: Error { case unavailable }

  private final class Slot: @unchecked Sendable {
    private let lock = NSLock()
    var active: AnyObject?
    var fenced = false

    func locked<T>(_ body: () throws -> T) rethrows -> T {
      lock.lock()
      defer { lock.unlock() }
      return try body()
    }
  }

  private static let slot = Slot()
  private static let magic: [UInt8] = [0x55, 0x45, 0x52, 1] // UER, format 1
  private static let header = 4 + 32 + 8 + 8 + 2
  private static let limit: Int64 = 9007199254740991

  private let owner = NSObject()
  private let epoch: Int64
  private let platform: String
  private let authority: EntryRecordAuthority
  private let box = DeviceBox()
  private var identity: Data
  private var floor: Data?
  private var busy = false
  private var closed = false
  private var uncertain = false

  private init(installation: Data, epoch: Int64, platform: String, authority: EntryRecordAuthority) {
    self.platform = platform
    self.identity = installation
    self.epoch = epoch
    self.authority = authority
  }

  static func open(installation: Data, epoch: Int64, platform: String,
                   authority: EntryRecordAuthority) throws -> EntryRecord {
    guard platform == "IP" || platform == "PA" else { throw Failure.unavailable }
    guard installation.count == 32, (1...limit).contains(epoch) else { throw Failure.unavailable }
    let identity = Data([UInt8](installation))
    guard identity.contains(where: { $0 != 0 }) else { throw Failure.unavailable }
    let record = EntryRecord(installation: identity, epoch: epoch, platform: platform, authority: authority)
    try record.start()
    return record
  }

  private func start() throws {
    try guarded(opening: true) {
      guard try authority.claim(owner: owner, installation: identity, epoch: epoch) else {
        throw Failure.unavailable
      }
      try checkpoint()
      uncertain = true
      floor = try box.readEntry(Self.access)
      try checkpoint()
      _ = try sample(.open)
    }
  }

  func read() throws -> Snapshot? {
    try guarded {
      let revision = try sample(.read)
      guard let floor else { return nil }
      return Snapshot(revision: revision, anchor: Data(floor.dropFirst(Self.header)))
    }
  }

  func live() -> Bool {
    do {
      return try guarded {
        _ = try sample(.live)
        return true
      }
    } catch {
      return false
    }
  }

  func advance(expectedRevision: Int64, anchor: Data) throws -> Int64 {
    try guarded {
      guard expectedRevision >= 0, expectedRevision < Self.limit, anchor.count == 44 else {
        throw Failure.unavailable
      }
      let revision = expectedRevision + 1
      // Freeze caller bytes before the first external sample.
      var next = Data(Self.magic)
      next.append(identity)
      withUnsafeBytes(of: epoch.bigEndian) { next.append(contentsOf: $0) }
      withUnsafeBytes(of: revision.bigEndian) { next.append(contentsOf: $0) }
      withUnsafeBytes(of: UInt16(anchor.count).bigEndian) { next.append(contentsOf: $0) }
      next.append(anchor)

      guard try revisionOf(next) == revision, try sample(.advance) == expectedRevision else {
        throw Failure.unavailable
      }
      let previous = floor
      try checkpoint()
      // Throws, loss, a failed CAS and failed readback are now ambiguous.
      // Only successful publication can clear this fence.
      uncertain = true
      let digest = try journalTransition(previous, next)
      let request = Request(owner: owner, use: .transition, journalDigest: digest)
      try checkpoint()
      try verify(request, authority.advance(request, previous: previous, next: next),
                 expected: next, revision: revision)
      try checkpoint()
      // The issuer may have invalidated a staged part during advance.
      guard try journalTransition(previous, next) == digest else { throw Failure.unavailable }
      try checkpoint()
      guard try box.swapEntry(Self.access, expected: previous, next: next) else {
        throw Failure.unavailable
      }
      try checkpoint()
      try verifyStored(next)
      _ = try journalTransition(previous, next)
      try authorize(.confirm, expected: next, revision: revision)
      _ = try journalTransition(previous, next)
      try verifyStored(next)
      floor = next
      journalStaged = nil
      return revision
    }
  }

  private func sample(_ use: Use) throws -> Int64 {
    let expected = floor
    let revision = try revisionOf(expected)
    try verifyStored(expected)
    try authorize(use, expected: expected, revision: revision)
    try verifyStored(expected)
    return revision
  }

  private func authorize(_ use: Use, expected: Data?, revision: Int64) throws {
    let request = Request(owner: owner, use: use)
    try checkpoint()
    try verify(request, authority.authorize(request), expected: expected, revision: revision)
  }

  private func verify(_ request: Request, _ head: VerifiedHead,
                      expected: Data?, revision: Int64) throws {
    try checkpoint()
    let application = head.applicationIdentifier
    let prefix = application.utf8.prefix(10)
    guard head.request === request, head.platform == platform, head.epoch == epoch,
          head.installation == identity, head.revision == revision,
          head.frame == expected, let bundle = Bundle.main.bundleIdentifier, !bundle.isEmpty,
          prefix.count == 10, prefix.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
          application == String(decoding: prefix, as: UTF8.self) + "." + bundle,
          journalGroup == nil || journalGroup == application else { throw Failure.unavailable }
    journalGroup = application
  }

  private func verifyStored(_ expected: Data?) throws {
    try checkpoint()
    guard try box.readEntry(Self.access) == expected else { throw Failure.unavailable }
    try checkpoint()
  }

  private func revisionOf(_ frame: Data?) throws -> Int64 {
    guard let frame else { return 0 }
    guard frame.count == Self.header + 44 else { throw Failure.unavailable }
    let bytes = [UInt8](frame)
    let generation = bytes[36..<44].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    let value = bytes[44..<52].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    guard bytes.prefix(4).elementsEqual(Self.magic),
          bytes[4..<36].elementsEqual(identity), generation == UInt64(epoch),
          let revision = Int64(exactly: value), (1...Self.limit).contains(revision),
          bytes[52] == 0, bytes[53] == 44,
          bytes[54..<58].elementsEqual([0x55, 0x4c, 0x45, 1]),
          bytes[58..<66].elementsEqual(bytes[44..<52]),
          bytes[66...].contains(where: { $0 != 0 }) else { throw Failure.unavailable }
    return revision
  }

  // ResidentJournal uses immutable, device-only Keychain items. No path,
  // sync, backup, mutable descriptor, key material or plaintext row. The
  // account is scoped to this installation and epoch across owner changes.
  // Each nonempty packet reserves part 0 exactly once. A final descriptor
  // commits its length and digest only after every part has been added.
  private static let journalService = "app.ultratel.entry.journal.v1"
  private static let journalChunk = 3072
  private static let journalHeader = 205
  private static let journalLimit = 32 * 1024 * 1024
  private var journalGroup: String?
  private var journalStaged: JournalStamp?

  private struct JournalStamp: Equatable {
    let locator: Data
    let previous: Data?
    let next: Data
    let digest: Data
  }

  enum JournalUse { case append, confirm, read }

  final class JournalRequest {
    let owner: AnyObject
    let installation: Data
    let epoch: Int64
    let use: JournalUse
    let locator: Data
    let previous: Data?
    let next: Data
    let encrypted: Data

    fileprivate init(_ owner: AnyObject, _ installation: Data, _ epoch: Int64,
                     _ use: JournalUse, _ locator: Data, _ previous: Data?,
                     _ next: Data, _ encrypted: Data) {
      self.owner = owner
      self.installation = installation
      self.epoch = epoch
      self.use = use
      self.locator = locator
      self.previous = previous
      self.next = next
      self.encrypted = encrypted
    }
  }

  struct VerifiedJournal {
    let request: JournalRequest
    // SHA-256 of the complete URJ1 packet, including its 205-byte header.
    let digest: Data
  }

  // Copy external buffers before sampling any provider. Data supplied by
  // another runtime can have a nonzero start index or borrowed storage.
  private func journalCopy(_ source: Data) throws -> Data {
    try source.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) -> Data in
      guard let base = bytes.baseAddress, bytes.count == source.count else {
        throw Failure.unavailable
      }
      return Data(bytes: base, count: bytes.count)
    }
  }

  private func journalLocator(_ source: Data) throws -> Data {
    guard source.count == 32 else { throw Failure.unavailable }
    let locator = try journalCopy(source)
    guard locator.contains(where: { $0 != 0 }) else { throw Failure.unavailable }
    return locator
  }

  private func journalAccount(_ locator: Data) -> String {
    var scope = Data(Self.journalService.utf8)
    scope.append(identity)
    withUnsafeBytes(of: epoch.bigEndian) { scope.append(contentsOf: $0) }
    scope.append(locator)
    return SHA256.hash(data: scope).map { String(format: "%02x", $0) }.joined()
  }

  private func journalStamp(_ raw: Data, _ locator: Data, _ count: Int,
                            _ digest: Data) throws -> JournalStamp {
    let length = count - Self.journalHeader
    guard raw.startIndex == 0, raw.count >= Self.journalHeader, raw.count <= count,
          digest.count == 32, (1...Self.journalLimit).contains(length), let size = UInt32(exactly: length),
          raw.prefix(4).elementsEqual([0x55, 0x52, 0x4a, 1]), raw[4] <= 1,
          raw[5..<9].reduce(UInt32(0), { ($0 << 8) | UInt32($1) }) == size else {
      throw Failure.unavailable
    }
    let previous = raw.subdata(in: 9..<107)
    let next = raw.subdata(in: 107..<Self.journalHeader)
    let number = try revisionOf(next)
    guard next.suffix(32) == locator else { throw Failure.unavailable }
    if raw[4] == 0 {
      guard number == 1, previous.allSatisfy({ $0 == 0 }) else { throw Failure.unavailable }
    } else {
      guard try revisionOf(previous) == number - 1, previous.suffix(32) != locator else {
        throw Failure.unavailable
      }
    }
    return JournalStamp(locator: locator, previous: raw[4] == 0 ? nil : previous,
                        next: next, digest: digest)
  }

  private func journalQuery(_ account: String) throws -> [String: Any] {
    try checkpoint()
    guard let group = journalGroup else { throw Failure.unavailable }
    let context = LAContext()
    context.interactionNotAllowed = true
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.journalService,
      kSecAttrAccount as String: account,
      kSecAttrAccessGroup as String: group,
      kSecAttrSynchronizable as String: false,
      kSecUseAuthenticationContext as String: context
    ]
  }

  private func journalAdd(_ account: String, _ bytes: Data) throws {
    var q = try journalQuery(account)
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
    q[kSecValueData as String] = bytes
    try checkpoint()
    guard (1...Self.journalChunk).contains(bytes.count),
          SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw Failure.unavailable }
    try checkpoint()
  }

  private func journalItem(_ account: String, _ count: Int) throws -> Data {
    var q = try journalQuery(account)
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    q[kSecReturnAttributes as String] = true
    q[kSecReturnData as String] = true
    var result: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
          let item = result as? [String: Any], let group = journalGroup,
          item[kSecAttrAccessGroup as String] as? String == group,
          item[kSecAttrService as String] as? String == Self.journalService,
          item[kSecAttrAccount as String] as? String == account,
          item[kSecAttrSynchronizable as String] as? Bool == false,
          item[kSecAttrAccessible as String] as? String ==
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String,
          let bytes = item[kSecValueData as String] as? Data, bytes.count == count else {
      throw Failure.unavailable
    }
    try checkpoint()
    return bytes
  }

  private func journalStore(_ stamp: JournalStamp, _ packet: Data) throws {
    let account = journalAccount(stamp.locator)
    let query = try journalQuery(account)
    guard SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound else {
      throw Failure.unavailable
    }
    var offset = 0
    while offset < packet.count {
      let end = offset + min(Self.journalChunk, packet.count - offset)
      try journalAdd(account + "." + String(offset), packet.subdata(in: offset..<end))
      offset = end
    }
    _ = try sample(.live)
    var descriptor = packet.subdata(in: 5..<9)
    descriptor.append(stamp.digest)
    try journalAdd(account, descriptor)
  }

  // Stream the comparison without a second packet-sized allocation.
  // Receive is private and synchronous, with no issuer call.
  private func journalParts(_ locator: Data,
                            receive: (Int, Data) throws -> Void) throws -> JournalStamp {
    let account = journalAccount(locator)
    let descriptor = try journalItem(account, 36)
    let size = descriptor.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    guard let length = Int(exactly: size), length > 0,
          length <= Self.journalLimit else { throw Failure.unavailable }
    let count = Self.journalHeader + length
    var offset = 0
    var stamp: JournalStamp?
    var hash = SHA256()
    while offset < count {
      let part = try journalItem(account + "." + String(offset), min(Self.journalChunk, count - offset))
      if offset == 0 {
        stamp = try journalStamp(part, locator, count, Data(descriptor.suffix(32)))
      }
      hash.update(data: part)
      try receive(offset, part)
      offset += part.count
    }
    guard let stamp, stamp.digest == Data(hash.finalize()),
          try journalItem(account, 36) == descriptor else { throw Failure.unavailable }
    return stamp
  }

  private func journalVerify(_ stamp: JournalStamp, _ bytes: Data, _ use: JournalUse) throws {
    let request = JournalRequest(owner, identity, epoch, use, stamp.locator, stamp.previous,
                                 stamp.next, bytes)
    try checkpoint()
    let result = try authority.journal(request)
    try checkpoint()
    guard result.request === request, result.digest == stamp.digest else {
      throw Failure.unavailable
    }
  }

  // The compiled adapter maps its resident to the private token captured
  // by claim. No method returns a token, key, credential or open capability.
  func appendJournal(owner captured: AnyObject, locator: Data, encrypted: Data) throws -> Bool {
    try guarded {
      guard captured === owner, encrypted.count > Self.journalHeader,
            encrypted.count - Self.journalHeader <= Self.journalLimit else {
        throw Failure.unavailable
      }
      let key = try journalLocator(locator)
      let bytes = try journalCopy(encrypted)
      let stamp = try journalStamp(bytes, key, bytes.count, Data(SHA256.hash(data: bytes)))
      guard stamp.previous == floor, key != journalStaged?.locator else { throw Failure.unavailable }
      uncertain = true
      _ = try sample(.live)
      try journalVerify(stamp, bytes, .append)
      _ = try sample(.live)
      try journalStore(stamp, bytes)
      let checked = try journalParts(key) { offset, part in
        guard offset <= bytes.count, part.count <= bytes.count - offset,
              part.elementsEqual(bytes[offset..<(offset + part.count)]) else {
          throw Failure.unavailable
        }
      }
      guard checked == stamp else { throw Failure.unavailable }
      try journalVerify(stamp, bytes, .confirm)
      _ = try sample(.live)
      guard try journalParts(key, receive: { _, _ in }) == stamp else { throw Failure.unavailable }
      try checkpoint()
      journalStaged = stamp
      return true
    }
  }

  func readJournal(owner captured: AnyObject, locator: Data) throws -> Data {
    try guarded {
      guard captured === owner else { throw Failure.unavailable }
      let key = try journalLocator(locator)
      uncertain = true
      let revision = try sample(.read)
      var bytes = Data()
      let stamp = try journalParts(key) { _, part in bytes.append(part) }
      let value = try revisionOf(stamp.next)
      // Cold open walks authenticated ancestors. A provisional successor
      // is readable only by its staging owner before the physical advance.
      guard value < revision || value == revision && stamp.next == floor ||
              value == revision + 1 && stamp.previous == floor && stamp == journalStaged else {
        throw Failure.unavailable
      }
      try journalVerify(stamp, bytes, .read)
      _ = try sample(.live)
      guard try journalParts(key, receive: { _, _ in }) == stamp else { throw Failure.unavailable }
      try checkpoint()
      return bytes
    }
  }

  // This check is synchronous and has no issuer callback between the
  // publication decision and authority.advance. The authority must still
  // spend the exact live permit and validate the independent signed head.
  private func journalTransition(_ previous: Data?, _ next: Data) throws -> Data {
    guard let stamp = journalStaged, stamp.previous == previous, stamp.next == next else {
      throw Failure.unavailable
    }
    let durable = try journalParts(stamp.locator) { _, _ in }
    guard durable == stamp else { throw Failure.unavailable }
    return stamp.digest
  }

  private func checkpoint() throws {
    try Self.slot.locked {
      guard Self.slot.active === owner, busy, !closed else { throw Failure.unavailable }
    }
  }

  // No external code executes under the gate. Recursion poisons this owner
  // while the outermost frame retains its slot through final revocation.
  private func guarded<T>(opening: Bool = false, _ body: () throws -> T) throws -> T {
    try Self.slot.locked {
      if opening {
        guard !Self.slot.fenced, Self.slot.active == nil else { throw Failure.unavailable }
        Self.slot.active = owner
      }
      guard Self.slot.active === owner, !closed else { throw Failure.unavailable }
      if busy {
        closed = true
        throw Failure.unavailable
      }
      busy = true
    }
    do {
      let result = try body()
      try Self.slot.locked {
        guard Self.slot.active === owner, busy, !closed else { throw Failure.unavailable }
        uncertain = false
        busy = false
      }
      return result
    } catch {
      Self.slot.locked {
        closed = true
        busy = false
      }
      retire()
      throw Failure.unavailable
    }
  }

  func close() {
    let release = Self.slot.locked {
      guard !closed, Self.slot.active === owner else { return false }
      closed = true
      return !busy
    }
    if release { retire() }
  }

  private func retire() {
    let released = (try? authority.revoke(owner: owner, uncertain: uncertain)) == true
    journalStaged = nil
    journalGroup = nil
    // Best effort: framework and copy-on-write buffers may persist.
    identity.resetBytes(in: identity.startIndex..<identity.endIndex)
    if var prior = floor {
      floor = nil
      prior.resetBytes(in: prior.startIndex..<prior.endIndex)
    }
    Self.slot.locked {
      if !released || Self.slot.active !== owner { Self.slot.fenced = true }
      if Self.slot.active === owner { Self.slot.active = nil }
    }
  }

  deinit { close() }
}

import Darwin

// Private resident for the independently measured embedder. The transport
// is synchronous and local, with neither an app channel nor a signer key.
// It must check the pinned image, installation, device key, permissions,
// exclusive owner and revocation on every operation, including partial
// claim cleanup. A signed success spends the exact requested capability.
// The supervisor owns durable replay protection and crash reconciliation.
typealias JournalExchange = (_ request: Data, _ sealedPacket: Data?) throws -> Data

struct JournalReceipt {
  let request: Data
  let response: Data
  let utcMicros: Int64
  let record: Data?
}

private enum ResidentDenied: Error { case unavailable }

private func residentCopy(_ value: Data) -> Data { Data([UInt8](value)) }
private func residentDigest(_ value: Data) -> Data { Data(SHA256.hash(data: value)) }
private func residentID(_ value: Data) -> Bool {
  value.count == 32 && value.contains { $0 != 0 }
}
private func residentNonce() throws -> Data {
  var data = Data(count: 32)
  let status = data.withUnsafeMutableBytes { raw in
    guard let base = raw.baseAddress else { return errSecParam }
    return SecRandomCopyBytes(kSecRandomDefault, 32, base)
  }
  guard status == errSecSuccess, residentID(data) else { throw ResidentDenied.unavailable }
  return data
}

private struct JournalWire {
  var data = Data()
  mutating func integer<T: FixedWidthInteger>(_ value: T) {
    withUnsafeBytes(of: value.bigEndian) { data.append(contentsOf: $0) }
  }
  mutating func field(_ value: Data?) throws {
    guard let size = UInt16(exactly: value?.count ?? 0) else { throw ResidentDenied.unavailable }
    integer(size)
    if let value { data.append(value) }
  }
  mutating func field(_ text: String) throws {
    guard text.utf8.allSatisfy({ $0 > 0 && $0 < 128 }) else { throw ResidentDenied.unavailable }
    try field(Data(text.utf8))
  }
}

private struct JournalReader {
  let data: Data
  var offset = 0
  mutating func take(_ size: Int) throws -> Data {
    guard size >= 0, size <= data.count - offset else { throw ResidentDenied.unavailable }
    defer { offset += size }
    return data.subdata(in: offset..<(offset + size))
  }
  mutating func number(_ count: Int = 8) throws -> Int64 {
    let value = try take(count).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    guard let exact = Int64(exactly: value) else { throw ResidentDenied.unavailable }
    return exact
  }

}

// Supply pins from immutable, independently authenticated provisioning.
// image is the release measurement covering modules, catalog and config.
// The signer pin is SHA256 of the Apple signing certificate, never a team
// name read from a caller. The locally measured executable and application
// identifier are also bound into the image slot of the signed prefix.
struct JournalPins {
  fileprivate let platform: String
  fileprivate let identity, point, prefix: Data
  fileprivate let epoch: Int64
  fileprivate let issuer: P256.Signing.PublicKey
  fileprivate let applicationIdentifier: String

  init(installation: Data, epoch: Int64, image: Data, executable: Data, signer: Data,
       devicePoint: Data, issuerSPKI: Data, origin: String, applicationIdentifier: String, platform: String) throws {
    guard platform == "IP" || platform == "PA" else { throw ResidentDenied.unavailable }
    self.platform = platform

    let team = applicationIdentifier.utf8.prefix(10)
    let labels = origin.dropFirst(8).split(separator: ".", omittingEmptySubsequences: false)
    guard !Thread.isMainThread, SecureEnclave.isAvailable,
          Bundle.main.bundleIdentifier == "app.ultratel.client",
          Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == "0.5.0",
          Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String == "5",
          team.count == 10, team.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
          applicationIdentifier == String(decoding: team, as: UTF8.self) + ".app.ultratel.client",
          origin.hasPrefix("https://"), origin.utf8.count <= 261, labels.count >= 2,
          labels.allSatisfy({ label in
            (1...63).contains(label.utf8.count) && !label.hasPrefix("xn--") &&
              label.first != "-" && label.last != "-" && label.utf8.allSatisfy {
                (97...122).contains($0) || (48...57).contains($0) || $0 == 45
              }
          }), let tld = labels.last, tld.count >= 2, tld.utf8.allSatisfy({ (97...122).contains($0) }),
          (1...9007199254740991).contains(epoch),
          [installation, image, signer, executable].allSatisfy(residentID),
          devicePoint.count == 65, devicePoint.first == 4, issuerSPKI.count == 91 else {
      throw ResidentDenied.unavailable
    }
    let point = residentCopy(devicePoint), spki = residentCopy(issuerSPKI)
    let issuer = try P256.Signing.PublicKey(derRepresentation: spki)
    guard issuer.derRepresentation == spki, issuer.x963Representation != point,
          try P256.Signing.PublicKey(x963Representation: point).x963Representation == point,
          let url = Bundle.main.executableURL, url.isFileURL,
          try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true,
          try url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == false else {
      throw ResidentDenied.unavailable
    }
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    var hash = SHA256()
    while let chunk = try file.read(upToCount: 131072), !chunk.isEmpty { hash.update(data: chunk) }
    let measured = Data(hash.finalize())
    guard measured == executable else { throw ResidentDenied.unavailable }
    var imageSlot = JournalWire()
    try imageSlot.field("app.ultratel.apple.image.v1")
    try imageSlot.field(applicationIdentifier)
    try imageSlot.field(image)
    try imageSlot.field(measured)
    self.applicationIdentifier = applicationIdentifier
    var header = JournalWire()
    for value in ["app.ultratel.resident.v1", "staging", platform, "0.5.0+5", origin] {
      try header.field(value)
    }
    identity = residentCopy(installation)
    self.epoch = epoch
    self.point = point
    self.issuer = issuer
    header.data.append(identity)
    header.integer(epoch)
    header.data.append(residentDigest(imageSlot.data))
    header.data.append(signer)
    header.data.append(point)
    header.data.append(residentDigest(spki))
    prefix = header.data
  }
}

// Sleep counts against the signed interval. Start charging before calling
// the supervisor and keep the shortest remaining publication budget.
private struct JournalLimit {
  let start: UInt64
  let at, until: Int64
  // Use the exact fractional remainder when comparing elapsed windows
  // at a common tick. The timebase is constant for this process.
  func remaining(_ now: UInt64) throws -> (micros: Int64, fraction: UInt64) {
    var info = mach_timebase_info_data_t()
    guard now >= start, mach_timebase_info(&info) == KERN_SUCCESS, info.denom > 0,
          info.numer > 0, until > at else { throw ResidentDenied.unavailable }
    let nanos = (now - start).multipliedFullWidth(by: UInt64(info.numer))
    let denominator = UInt64(info.denom) * 1000
    guard nanos.high < denominator else { throw ResidentDenied.unavailable }
    let (elapsed, fraction) = denominator.dividingFullWidth(nanos)
    guard elapsed < UInt64(until - at) else { throw ResidentDenied.unavailable }
    return (until - at - Int64(elapsed), fraction)
  }
}

private final class JournalAuthority: EntryRecordAuthority {
  private enum Phase { case empty, appending, staged, held, voted, swapped, published, refused, confirmed }
  private struct Row: Equatable {
    let previous: Data?
    let next, digest: Data
  }
  let pins: JournalPins
  private let exchange: JournalExchange
  private var ownerID: Data
  private var captured: AnyObject?
  private var sequence: Int64 = 0
  private var utc: Int64 = 0
  private var current: Data?
  private var latest, held, earliest: JournalLimit?
  private var pending: Row?
  private var decision: Data?
  private var phase: Phase = .empty
  private var dirty = false
  private let gate = NSLock()
  private var stopped = false
  private var unknown = false
  private var drained = false

  init(pins: JournalPins, exchange: @escaping JournalExchange) throws {
    self.pins = pins
    self.exchange = exchange
    ownerID = try residentNonce()
  }

  func interrupt(_ uncertain: Bool) {
    gate.lock()
    stopped = true
    unknown = unknown || uncertain
    gate.unlock()
  }

  var released: Bool {
    gate.lock()
    defer { gate.unlock() }
    return drained
  }

  private func active() throws {
    gate.lock()
    defer { gate.unlock() }
    guard !stopped, captured != nil, !Thread.isMainThread else { throw ResidentDenied.unavailable }
  }

  func checkpoint() throws {
    try active()
    guard let latest else { throw ResidentDenied.unavailable }
    let now = mach_continuous_time()
    _ = try latest.remaining(now)
    _ = try earliest?.remaining(now)
  }

  // Called only after the physical store, signature, catalog and final
  // protected readback have returned to their exclusive owner. Retain
  // the original budget across calls while a publication is pending.
  func finishTurn() throws {
    try checkpoint()
    if phase == .empty {
      guard pending == nil, held == nil, decision == nil else { throw ResidentDenied.unavailable }
      earliest = nil
    }
  }

  func owner() throws -> AnyObject {
    try active()
    guard let captured else { throw ResidentDenied.unavailable }
    return captured
  }

  private func revision(_ frame: Data?) throws -> Int64 {
    guard let frame else { return 0 }
    guard frame.count == 98 else { throw ResidentDenied.unavailable }
    var input = JournalReader(data: frame)
    guard try input.number(4) == 0x55455201, try input.take(32) == pins.identity,
          try input.number() == pins.epoch else { throw ResidentDenied.unavailable }
    let n = try input.number()
    guard (1...9007199254740991).contains(n), try input.number(2) == 44,
          try input.number(4) == 0x554c4501, try input.number() == n,
          try residentID(input.take(32)) else { throw ResidentDenied.unavailable }
    return n
  }

  // Standard operations use the same big-endian request and receipt as
  // Android. The owner never sends a candidate head for a read or claim.
  // Each challenge is fresh even for a repeated read of the same row.
  @discardableResult private func issue(_ operation: String, row: Row? = nil,
                                        packet: Data? = nil, advance: Bool = false) throws -> JournalReceipt {
    let terminal = operation == "CLOSE" || operation == "FENCE"
    if !terminal { try active() }
    var request = JournalWire(data: pins.prefix)
    request.data.append(ownerID)
    request.data.append(try residentNonce())
    try request.field(operation)
    try request.field(row?.previous)
    try request.field(row?.next)
    try request.field(row?.digest)
    try request.field(row != nil && row == pending ? decision : nil)

    let start = mach_continuous_time()
    if !terminal {
      _ = try earliest?.remaining(start)
      try active()
    }
    let returned = try exchange(residentCopy(request.data), packet)
    guard (33...195).contains(returned.count) else { throw ResidentDenied.unavailable }
    let response = residentCopy(returned)
    var input = JournalReader(data: response)
    let serial = try input.number(), at = try input.number(), until = try input.number()
    let head: Data?
    switch try input.number(1) {
    case 1: head = nil
    case 2: head = try input.take(98)
    default: throw ResidentDenied.unavailable
    }

    let count = response.count - input.offset
    guard (8...72).contains(count) else { throw ResidentDenied.unavailable }
    let message = request.data + response.prefix(input.offset)
    let der = try input.take(count)
    let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
    guard signature.derRepresentation == der, pins.issuer.isValidSignature(signature, for: message),
          serial > sequence, at >= utc, at > 0, at < until, until <= 253402300799999999 else {
      throw ResidentDenied.unavailable
    }
    let n = try revision(head)
    // Preserve both independent bounds. A stalled UTC clock can make a
    // shorter absolute expiry look longer on the elapsed-time clock.
    let priorExpiry = earliest == nil ? until : (latest?.until ?? until)
    let horizon = terminal ? until : min(until, held?.until ?? until, earliest?.until ?? until, priorExpiry)
    let limit = JournalLimit(start: start, at: at, until: horizon)
    let end = mach_continuous_time()
    let remaining = try limit.remaining(end)
    if terminal {
      let old = try revision(current)
      guard n > old || head == current else { throw ResidentDenied.unavailable }
    } else {
      try active()
      guard operation == "CLAIM" || head == (advance ? row?.next : current) else {
        throw ResidentDenied.unavailable
      }
      if let prior = earliest {
        let old = try prior.remaining(end)
        if remaining.micros < old.micros ||
           (remaining.micros == old.micros && remaining.fraction > old.fraction) {
          earliest = limit
        }
      } else {
        earliest = limit
      }

    }
    current = head
    latest = limit
    sequence = serial
    utc = at
    return JournalReceipt(request: request.data, response: response, utcMicros: at, record: head)
  }

  func claim(owner: AnyObject, installation: Data, epoch: Int64) throws -> Bool {
    guard captured == nil, pins.identity == installation, pins.epoch == epoch else {
      throw ResidentDenied.unavailable
    }
    captured = owner
    dirty = true
    try issue("CLAIM")
    dirty = false
    return true
  }

  private func head(_ request: EntryRecord.Request) throws -> EntryRecord.VerifiedHead {
    try checkpoint()
    return EntryRecord.VerifiedHead(request: request, platform: pins.platform, installation: pins.identity,
                                    applicationIdentifier: pins.applicationIdentifier, epoch: pins.epoch,
                                    revision: try revision(current), frame: current)
  }

  func authorize(_ request: EntryRecord.Request) throws -> EntryRecord.VerifiedHead {
    guard try request.owner === owner(), request.journalDigest == nil else {
      throw ResidentDenied.unavailable
    }
    switch request.use {
    case .open:
      try issue("OPEN")

    case .live: try issue("LIVE", row: pending)
    case .read: try issue("READ", row: pending)
    case .advance:
      guard phase == .voted, let pending, decision != nil else { throw ResidentDenied.unavailable }
      try issue("ADVANCE", row: pending)
    case .confirm:
      if phase == .swapped, let pending {
        try issue("CONFIRM", row: pending)
        phase = .published
      } else {
        throw ResidentDenied.unavailable
      }
    case .transition: throw ResidentDenied.unavailable

    }
    return try head(request)
  }

  func journal(_ request: EntryRecord.JournalRequest) throws -> EntryRecord.VerifiedJournal {
    let packet = request.encrypted
    guard try request.owner === owner(), request.installation == pins.identity, request.epoch == pins.epoch,
          (206...(205 + 32 * 1024 * 1024)).contains(packet.count), packet.startIndex == 0 else {
      throw ResidentDenied.unavailable
    }
    var input = JournalReader(data: packet)
    guard try input.number(4) == 0x55524a01, try input.number(1) == (request.previous == nil ? 0 : 1),
          try input.number(4) == Int64(packet.count - 205),
          try input.take(98) == (request.previous ?? Data(count: 98)),
          try input.take(98) == request.next, request.next.suffix(32) == request.locator,
          request.previous?.suffix(32) != request.locator else { throw ResidentDenied.unavailable }
    let before = try revision(request.previous), n = try revision(request.next), floor = try revision(current)
    let row = Row(previous: request.previous, next: request.next, digest: residentDigest(packet))
    guard n == before + 1, residentID(row.digest) else { throw ResidentDenied.unavailable }
    switch request.use {
    case .append:
      guard phase == .empty, pending == nil, before == floor, row.previous == current else {
        throw ResidentDenied.unavailable
      }
      dirty = true
      try issue("APPEND_ROW", row: row, packet: packet)
      pending = row
      phase = .appending
    case .confirm:
      // EntryRecord compared all immutable parts and the durable descriptor.
      // READ_ROW verifies this exact unwithdrawn reservation a second time.
      guard phase == .appending, pending == row else { throw ResidentDenied.unavailable }
      try issue("READ_ROW", row: row, packet: packet)
      phase = .staged
    case .read:
      if n > floor {
        guard phase == .staged || phase == .held, row == pending, row.previous == current else {
          throw ResidentDenied.unavailable
        }
      } else if n == floor {
        guard row.next == current, pending?.next != row.next || row == pending else {
          throw ResidentDenied.unavailable
        }
      }
      // For historical rows the protected service also verifies ancestry.
      try issue("READ_ROW", row: row, packet: packet)
    }
    guard residentDigest(packet) == row.digest else { throw ResidentDenied.unavailable }
    try checkpoint()
    return EntryRecord.VerifiedJournal(request: request, digest: row.digest)
  }

  func certified() throws -> JournalReceipt { try issue("CERTIFIED", row: pending) }

  private func staged(_ digest: Data) throws -> Row {
    guard phase == .staged, let pending, pending.digest == digest else { throw ResidentDenied.unavailable }
    return pending
  }

  func locator(_ digest: Data) throws -> Data { try staged(digest).next.subdata(in: 66..<98) }

  func withdraw(_ digest: Data) throws {
    try issue("WITHDRAW", row: staged(digest))
    clearRow()
  }

  func hold(_ digest: Data) throws -> Int64 {
    let receipt = try issue("HOLD", row: staged(digest))
    held = latest
    phase = .held
    return receipt.utcMicros
  }

  func vote(_ expected: Int64, _ anchor: Data, _ commitment: Data) throws {
    try checkpoint()
    guard phase == .held, let pending, expected == (try revision(current)),
          anchor == pending.next.suffix(44), residentID(commitment) else {
      throw ResidentDenied.unavailable
    }
    decision = residentCopy(commitment)
    phase = .voted
  }

  func advance(_ request: EntryRecord.Request, previous: Data?, next: Data) throws -> EntryRecord.VerifiedHead {
    guard try request.owner === owner(), case .transition = request.use, phase == .voted,
          let pending, decision != nil, previous == current, previous == pending.previous,
          next == pending.next, request.journalDigest == pending.digest,
          try revision(next) == revision(previous) + 1 else { throw ResidentDenied.unavailable }
    try issue("TRANSITION", row: pending, advance: true)
    phase = .swapped
    return try head(request)
  }

  func refuse() throws {
    guard phase == .held, let pending, decision == nil else { throw ResidentDenied.unavailable }
    try issue("REFUSE", row: pending)
    phase = .refused
  }

  func confirm() throws -> JournalReceipt {
    guard phase == .published || phase == .refused, let pending else { throw ResidentDenied.unavailable }
    let receipt = try issue(phase == .published ? "ACK_PUBLISHED" : "ACK_REFUSED", row: pending)
    phase = .confirmed
    return receipt
  }

  func release() throws {
    guard phase == .confirmed, let pending else { throw ResidentDenied.unavailable }
    try issue("RELEASE", row: pending)
    clearRow()
  }

  private func clearRow() {
    if var digest = decision {
      decision = nil
      digest.resetBytes(in: digest.startIndex..<digest.endIndex)
    }
    held = nil
    pending = nil
    dirty = false
    phase = .empty
  }

  func revoke(owner: AnyObject, uncertain: Bool) throws -> Bool {
    guard captured === owner else { return false }
    gate.lock()
    let fence = !stopped || dirty || unknown || uncertain
    stopped = true
    captured = nil
    gate.unlock()
    defer {
      clearRow()
      current = nil
      ownerID.resetBytes(in: ownerID.startIndex..<ownerID.endIndex)
    }
    try issue(fence ? "FENCE" : "CLOSE")
    gate.lock()
    drained = true
    gate.unlock()
    return true
  }

}

// The only returned object is the resident. EntryRecord, its storage token,
// and JournalAuthority remain private. Run on a serial background worker.
// No monitor is held across the supervisor, decision or Keychain calls.
final class JournalOwner {
  private let record: EntryRecord
  private let authority: JournalAuthority
  private let gate = NSLock()
  private var busy = false
  private var closed = false
  private var held: Publication?
  private var decide: (() throws -> Data?)?

  private init(_ record: EntryRecord, _ authority: JournalAuthority) {
    self.record = record
    self.authority = authority
  }

  static func open(pins: JournalPins, exchange: @escaping JournalExchange) throws -> JournalOwner {
    guard !Thread.isMainThread, SecureEnclave.isAvailable else { throw ResidentDenied.unavailable }
    let authority = try JournalAuthority(pins: pins, exchange: exchange)
    let record = try EntryRecord.open(installation: pins.identity, epoch: pins.epoch,
                                      platform: pins.platform, authority: authority)
    do {
      // A non-nil point requires an existing Secure Enclave key. Missing
      // hardware state cannot silently trigger provisioning.
      let proof = try DeviceProof(current: { (try? authority.checkpoint()) != nil },
        utcSeconds: { ((try? authority.certified().utcMicros) ?? 0) / 1_000_000 }, expectedPoint: pins.point)
      guard try proof.provision() == pins.point else { throw ResidentDenied.unavailable }
      guard record.live() else { throw ResidentDenied.unavailable }
      try authority.finishTurn()
      return JournalOwner(record, authority)
    } catch {
      authority.interrupt(true)
      record.close()
      throw ResidentDenied.unavailable
    }
  }

  private func run<T>(_ publication: Publication? = nil, _ body: () throws -> T) throws -> T {
    gate.lock()
    guard !closed else { gate.unlock(); throw ResidentDenied.unavailable }
    // Reject a stale publication before checking reentry. A callback
    // from an earlier reservation must not retire its successor.
    guard publication == nil || publication === held else { gate.unlock(); throw ResidentDenied.unavailable }
    if busy || Thread.isMainThread {
      closed = true
      authority.interrupt(true)
      let release = !busy
      gate.unlock()
      if release { record.close() }
      throw ResidentDenied.unavailable
    }
    busy = true
    gate.unlock()
    do {
      let value = try body()
      gate.lock()
      guard !closed else { gate.unlock(); throw ResidentDenied.unavailable }
      do { try authority.finishTurn() } catch { gate.unlock(); throw error }
      busy = false
      gate.unlock()
      return value
    } catch {
      gate.lock()
      closed = true
      busy = false
      authority.interrupt(true)
      gate.unlock()
      held = nil
      decide = nil
      record.close()
      throw ResidentDenied.unavailable
    }
  }

  func read() throws -> EntryRecord.Snapshot? { try run { try record.read() } }

  func certified() throws -> JournalReceipt {
    try run {
      guard record.live() else { throw ResidentDenied.unavailable }
      return try authority.certified()
    }
  }

  func sampleUtcMicros() throws -> Int64 { try certified().utcMicros }

  func append(locator: Data, encrypted: Data) throws -> Bool {
    try run {
      guard held == nil else { throw ResidentDenied.unavailable }
      return try record.appendJournal(owner: authority.owner(), locator: locator, encrypted: encrypted)
    }
  }

  func readJournal(locator: Data) throws -> Data {
    try run { try record.readJournal(owner: authority.owner(), locator: locator) }
  }

  func withdraw(packetDigest: Data) throws {
    try run {
      guard held == nil, residentID(packetDigest) else { throw ResidentDenied.unavailable }
      try authority.withdraw(residentCopy(packetDigest))
      guard record.live() else { throw ResidentDenied.unavailable }
    }
  }

  // Consume the measured publication decision only once. A positive
  // commitment must still be independently authorized by TRANSITION.
  func hold(packetDigest: Data, takeDecision: @escaping () throws -> Data?) throws -> Publication {
    try run {
      guard held == nil, residentID(packetDigest) else { throw ResidentDenied.unavailable }
      let digest = residentCopy(packetDigest)
      let locator = try authority.locator(digest)
      let packet = try record.readJournal(owner: authority.owner(), locator: locator)
      guard residentDigest(packet) == digest else { throw ResidentDenied.unavailable }
      let publication = Publication(owner: self, utc: try authority.hold(digest))
      decide = takeDecision
      gate.lock()
      held = publication
      gate.unlock()
      return publication
    }
  }

  private func take(_ publication: Publication) throws -> Data? {
    try authority.checkpoint()
    guard held === publication, let callback = decide else { throw ResidentDenied.unavailable }
    decide = nil
    let value = try callback()
    try authority.checkpoint()
    return value
  }

  final class Publication {
    private weak var resident: JournalOwner?
    let utcMicros: Int64
    private var confirmed = false
    fileprivate init(owner: JournalOwner, utc: Int64) {
      resident = owner
      utcMicros = utc
    }
    func advance(expectedRevision: Int64, anchor: Data) throws -> Int64 {
      guard let resident else { throw ResidentDenied.unavailable }
      return try resident.run(self) {
        guard anchor.count == 44 else { throw ResidentDenied.unavailable }
        let captured = residentCopy(anchor)
        guard let vote = try resident.take(self) else { throw ResidentDenied.unavailable }
        try resident.authority.vote(expectedRevision, captured, vote)
        return try resident.record.advance(expectedRevision: expectedRevision, anchor: captured)
      }
    }
    func refuse() throws -> Bool {
      guard let resident else { throw ResidentDenied.unavailable }
      return try resident.run(self) {
        guard try resident.take(self) == nil else { throw ResidentDenied.unavailable }
        try resident.authority.refuse()
        return true
      }
    }
    func confirm() throws -> JournalReceipt {
      guard let resident else { throw ResidentDenied.unavailable }
      return try resident.run(self) {
        guard !confirmed, resident.decide == nil, resident.record.live() else {
          throw ResidentDenied.unavailable
        }
        let receipt = try resident.authority.confirm()
        confirmed = true
        return receipt
      }
    }
    func release() throws -> Bool {
      guard let resident else { throw ResidentDenied.unavailable }
      return try resident.run(self) {
        guard confirmed else { throw ResidentDenied.unavailable }
        try resident.authority.release()
        resident.gate.lock()
        resident.held = nil
        resident.gate.unlock()
        return true
      }
    }
  }

  @discardableResult func fence(uncertain: Bool) -> Bool {
    gate.lock()
    if closed { gate.unlock(); return authority.released }
    closed = true
    authority.interrupt(uncertain || busy)
    let release = !busy
    gate.unlock()
    if release {
      decide = nil
      held = nil
      record.close()
    }
    return authority.released
  }

  func close() { _ = fence(uncertain: false) }
  deinit { close() }
}
