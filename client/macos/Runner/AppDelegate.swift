import Cocoa
import FlutterMacOS
import CryptoKit
import Darwin
import LocalAuthentication
import Security

@main
final class AppDelegate: FlutterAppDelegate {
  private var primary: MainFlutterWindow? { mainFlutterWindow as? MainFlutterWindow }

  override func applicationWillFinishLaunching(_ notification: Notification) {
    super.applicationWillFinishLaunching(notification)
    if let controller = primary?.contentViewController as? FlutterViewController {
      RegisterGeneratedPlugins(registry: controller)
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    false
  }

  override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    primary?.restoreMain()
    return false
  }

  override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    guard let primary, !primary.canTerminate else { return .terminateNow }
    primary.requestQuit()
    return .terminateCancel
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }
}

// The signed embedder is the only caller. No method channel, app-launch hook,
// environment value or local record supplies provisioning or signing rights.
// All operations below are synchronous and run on a serial background worker.

private enum ProtectedError: Error { case unavailable }

private func wipe(_ value: inout Data) {
  value.resetBytes(in: value.startIndex..<value.endIndex)
}

private func hash(_ value: Data) -> Data { Data(SHA256.hash(data: value)) }

private func nonzero(_ value: Data) -> Bool {
  value.count == 32 && value.contains { $0 != 0 }
}

private func silentContext() -> LAContext {
  let context = LAContext()
  context.interactionNotAllowed = true
  return context
}

// These pins come from an independently authenticated, immutable release.
// A valid Apple signature alone is insufficient to select an installation.
struct MacRelease: Equatable {
  let team: String
  let identifier: String
  let codeHash: Data
  let build: String
  let origin: String
  let catalogKey: Data
  let catalogDigest: Data

  fileprivate func validate() throws -> String {
    let flags = SecCSFlags(rawValue: 0)
    var code: SecCode?
    var staticCode: SecStaticCode?
    var requirement: SecRequirement?
    var result: CFDictionary?
    guard !team.isEmpty, !identifier.isEmpty, !codeHash.isEmpty,
          nonzero(catalogKey), nonzero(catalogDigest),
          SecCodeCopySelf(flags, &code) == errSecSuccess, let code,
          SecRequirementCreateWithString("anchor apple generic" as CFString, flags,
                                         &requirement) == errSecSuccess, let requirement,
          SecCodeCheckValidity(code, flags, requirement) == errSecSuccess,
          SecCodeCopyStaticCode(code, flags, &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation),
                                        &result) == errSecSuccess,
          let info = result as? [String: Any],
          info[kSecCodeInfoTeamIdentifier as String] as? String == team,
          info[kSecCodeInfoIdentifier as String] as? String == identifier,
          info[kSecCodeInfoUnique as String] as? Data == codeHash,
          let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
          entitlements["com.apple.security.get-task-allow"] as? Bool != true,
          entitlements["com.apple.security.cs.disable-library-validation"] as? Bool != true,
          let group = entitlements["com.apple.application-identifier"] as? String,
          group == team + "." + identifier, Bundle.main.bundleIdentifier == identifier,
          let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
          let number = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
          build == "0.5.0+5", build == version + "+" + number else {
      throw ProtectedError.unavailable
    }
    try DeviceProof.target(origin)
    guard let parts = URLComponents(string: origin), parts.query == nil,
          parts.port == nil, parts.path == "" || parts.path == "/",
          origin == "https://" + String(origin.dropFirst(8).prefix { $0 != "/" }) + parts.path else {
      throw ProtectedError.unavailable
    }
    return group
  }
}

// Keep the descriptor and its lock open for the entire owner lifetime. O_EXLOCK
// conflicts with other Runner processes and is released by the kernel on exit.
// Every operation checks the directory and lock inode again. Conditional
// Keychain writes also match a fresh, per-item generation to reject stale CAS.
private final class DeviceBox {
  enum Slot: String { case entry, catalog, proof, mls }
  private static let service = "app.ultratel.box.v1"
  private static let folder = "app.ultratel.protected.v1"
  private static let lockName = "owner.lock"
  private let group: String
  private let parent: Int32
  let directory: Int32
  private let lock: Int32

  private init(group: String, parent: Int32, directory: Int32, lock: Int32) {
    self.group = group
    self.parent = parent
    self.directory = directory
    self.lock = lock
  }

  deinit {
    Darwin.close(lock)
    Darwin.close(directory)
    Darwin.close(parent)
  }

  static func open(group: String) throws -> DeviceBox {
    guard SecureEnclave.isAvailable,
          silentContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
      throw ProtectedError.unavailable
    }
    let support = try FileManager.default.url(for: .applicationSupportDirectory,
                                               in: .userDomainMask, appropriateFor: nil,
                                               create: false)
    let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY
    var root = Darwin.open(support.path, flags)
    if root < 0, errno == ENOENT {
      // The sandbox's Application Support directory may not exist on first
      // launch. Create only the final component under the owned Library.
      let library = Darwin.open(support.deletingLastPathComponent().path, flags)
      guard library >= 0 else { throw ProtectedError.unavailable }
      defer { Darwin.close(library) }
      var parentInfo = stat()
      let component = support.lastPathComponent
      guard component == "Application Support",
            fstat(library, &parentInfo) == 0, parentInfo.st_uid == geteuid(),
            mkdirat(library, component, 0o700) == 0 || errno == EEXIST else {
        throw ProtectedError.unavailable
      }
      root = openat(library, component, flags)
    }
    guard root >= 0 else { throw ProtectedError.unavailable }
    var transferred = false
    defer { if !transferred { Darwin.close(root) } }
    var info = stat()
    guard fstat(root, &info) == 0, info.st_uid == geteuid(),
          mkdirat(root, folder, 0o700) == 0 || errno == EEXIST else {
      throw ProtectedError.unavailable
    }
    let dir = openat(root, folder, flags)
    guard dir >= 0 else { throw ProtectedError.unavailable }
    defer { if !transferred { Darwin.close(dir) } }
    try check(dir, parent: root, name: folder, isDirectory: true)
    let file = openat(dir, lockName, O_RDWR | O_CREAT | O_EXLOCK | O_NONBLOCK |
                      O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard file >= 0 else { throw ProtectedError.unavailable }
    let box = DeviceBox(group: group, parent: root, directory: dir, lock: file)
    transferred = true
    try box.current()
    var url = support.appendingPathComponent(folder, isDirectory: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try url.setResourceValues(values)
    guard try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true
    else { throw ProtectedError.unavailable }
    try box.current()
    return box
  }

  @discardableResult
  static func check(_ fd: Int32, parent: Int32, name: String,
                    isDirectory: Bool = false) throws -> off_t {
    var file = stat(), path = stat()
    let type = isDirectory ? S_IFDIR : S_IFREG
    guard fstat(fd, &file) == 0,
          fstatat(parent, name, &path, AT_SYMLINK_NOFOLLOW) == 0,
          file.st_dev == path.st_dev, file.st_ino == path.st_ino,
          file.st_uid == geteuid(), file.st_mode & S_IFMT == type,
          file.st_mode & 0o7777 == (isDirectory ? 0o700 : 0o600),
          isDirectory || file.st_nlink == 1 else { throw ProtectedError.unavailable }
    return file.st_size
  }

  func current() throws {
    guard SecureEnclave.isAvailable else { throw ProtectedError.unavailable }
    try Self.check(directory, parent: parent, name: Self.folder, isDirectory: true)
    try Self.check(lock, parent: directory, name: Self.lockName)
  }

  private func query(_ slot: Slot) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecUseDataProtectionKeychain as String: true,
      kSecAttrAccessGroup as String: group,
      kSecAttrService as String: Self.service,
      kSecAttrAccount as String: slot.rawValue,
      kSecAttrSynchronizable as String: false,
      kSecUseAuthenticationContext as String: silentContext()
    ]
  }

  private func item(_ slot: Slot) throws -> (bytes: Data, generation: Data)? {
    try current()
    var request = query(slot)
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    request[kSecReturnAttributes as String] = true
    request[kSecReturnData as String] = true
    var result: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let fields = result as? [String: Any],
          fields[kSecAttrAccessGroup as String] as? String == group,
          fields[kSecAttrService as String] as? String == Self.service,
          fields[kSecAttrAccount as String] as? String == slot.rawValue,
          fields[kSecAttrSynchronizable as String] as? Bool == false,
          fields[kSecAttrAccessible as String] as? String ==
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String,
          let generation = fields[kSecAttrGeneric as String] as? Data, nonzero(generation),
          let bytes = fields[kSecValueData as String] as? Data, (1...8192).contains(bytes.count)
    else { throw ProtectedError.unavailable }
    return (bytes, generation)
  }

  func read(_ slot: Slot) throws -> Data? { try item(slot)?.bytes }

  func swap(_ slot: Slot, expected: Data?, next: Data) throws {
    try replace(slot, expected: expected, next: next)
  }

  func clearMls(expected: Data) throws {
    try replace(.mls, expected: expected, next: nil)
  }

  private func replace(_ slot: Slot, expected: Data?, next: Data?) throws {
    let old = try item(slot)
    guard old?.bytes == expected, expected != next,
          next.map({ (1...8192).contains($0.count) }) ?? true else {
      throw ProtectedError.unavailable
    }
    var request = query(slot)
    var generation: Data?
    let status: OSStatus
    if let old { request[kSecAttrGeneric as String] = old.generation }
    if let next {
      let token = try randomBytes()
      guard token != old?.generation else { throw ProtectedError.unavailable }
      generation = token
      let fields = [kSecValueData as String: next, kSecAttrGeneric as String: token]
      if old == nil {
        request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        for (key, value) in fields { request[key] = value }
        status = SecItemAdd(request as CFDictionary, nil)
      } else {
        status = SecItemUpdate(request as CFDictionary, fields as CFDictionary)
      }
    } else {
      guard slot == .mls, old != nil else { throw ProtectedError.unavailable }
      status = SecItemDelete(request as CFDictionary)
    }
    guard status == errSecSuccess else { throw ProtectedError.unavailable }
    let actual = try item(slot)
    guard actual?.generation == generation, actual?.bytes == next else {
      throw ProtectedError.unavailable
    }
  }
}

private func randomBytes() throws -> Data {
  var value = Data(count: 32)
  let status = value.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) -> OSStatus in
    guard let address = buffer.baseAddress else { return errSecParam }
    return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
  }
  guard status == errSecSuccess, nonzero(value) else { throw ProtectedError.unavailable }
  return value
}

// Compare exact signed wire bytes to the canonical eight-field encoding.
// Duplicate keys, alternate numeric encodings and trailing bytes are rejected.
private struct CatalogSeal {
  let floor: Data
  let from: Date
  let until: Date

  private static func decimal(_ text: String) throws -> Int64 {
    guard let n = Int64(text), (1...EntryRecord.limit).contains(n),
          text.utf8.elementsEqual(String(n).utf8) else { throw ProtectedError.unavailable }
    return n
  }

  static func revision(_ floor: Data) throws -> Int64 {
    guard (66...81).contains(floor.count), let value = String(data: floor, encoding: .ascii)
    else { throw ProtectedError.unavailable }
    let pieces = value.split(separator: ".", omittingEmptySubsequences: false)
    guard pieces.count == 2, pieces[1].utf8.count == 64,
          pieces[1].utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
          pieces[1].contains(where: { $0 != "0" }) else { throw ProtectedError.unavailable }
    return try decimal(String(pieces[0]))
  }

  init(_ body: Data, signature: Data, release: MacRelease) throws {
    let key = try Curve25519.Signing.PublicKey(rawRepresentation: release.catalogKey)
    guard (1...8192).contains(body.count), signature.count == 64,
          hash(body) == release.catalogDigest, key.isValidSignature(signature, for: body),
          let fields = try? JSONDecoder().decode([String: String].self, from: body),
          let edition = fields["revision"], let start = fields["from"],
          let end = fields["until"] else { throw ProtectedError.unavailable }
    let revision = try Self.decimal(edition)
    let first = try Self.decimal(start), last = try Self.decimal(end)
    let canonical = """
    {"domain":"ultratel.client.v1","environment":"staging","platform":"MC","build":"\(release.build)","origin":"\(release.origin)","revision":"\(revision)","from":"\(first)","until":"\(last)"}
    """
    guard body.elementsEqual(canonical.utf8), last <= 253402300799,
          first < last, last - first <= 86400 else { throw ProtectedError.unavailable }
    from = Date(timeIntervalSince1970: TimeInterval(first))
    until = Date(timeIntervalSince1970: TimeInterval(last))
    let hex = release.catalogDigest.map { String(format: "%02x", $0) }.joined()
    floor = Data((edition + "." + hex).utf8)
  }

  func valid(at now: Date) -> Bool { now >= from && now < until }
}

// Only authenticated plaintext crosses the native storage boundary. The random
// AES key is confined to a device-only descriptor. A new file is durable before
// its descriptor can become current. Ambiguous publication retains both files.
private struct MlsBox {
  static let limit = 32 * 1024 * 1024
  let box: DeviceBox
  let installation: Data
  let epoch: Int64

  private func aad(_ name: String) -> Data {
    var bytes = Data("app.ultratel.mls.v1".utf8)
    bytes.append(installation)
    withUnsafeBytes(of: epoch.bigEndian) { bytes.append(contentsOf: $0) }
    bytes.append(contentsOf: name.utf8)
    return bytes
  }

  private func name(_ descriptor: Data) throws -> String {
    guard descriptor.count == 69, descriptor.first == 1,
          let text = String(data: descriptor.dropFirst().prefix(36), encoding: .ascii),
          let id = UUID(uuidString: text), id.uuidString == text,
          descriptor.suffix(32).contains(where: { $0 != 0 }) else { throw ProtectedError.unavailable }
    return text
  }

  private func load(_ name: String) throws -> Data {
    try box.current()
    let fd = openat(box.directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { throw ProtectedError.unavailable }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    let size = try DeviceBox.check(fd, parent: box.directory, name: name)
    guard (29...(Self.limit + 28)).contains(Int(size)),
          let data = try file.read(upToCount: Int(size) + 1), data.count == size,
          try DeviceBox.check(fd, parent: box.directory, name: name) == size else {
      throw ProtectedError.unavailable
    }
    return data
  }

  // At startup check the signed ciphertext binding without decrypting MLS
  // material. Opening the plaintext requires a separate live operation permit.
  func ciphertext(_ descriptor: Data?, expected: Data?) throws -> Data? {
    guard let descriptor else {
      guard expected == nil else { throw ProtectedError.unavailable }
      return nil
    }
    let id = try name(descriptor)
    let bytes = try load(id)
    guard hash(bytes) == expected else { throw ProtectedError.unavailable }
    return bytes
  }

  func read(_ descriptor: Data?, expected: Data?) throws -> Data? {
    guard let bytes = try ciphertext(descriptor, expected: expected), let descriptor else {
      return nil
    }
    let id = try name(descriptor)
    var raw = Data(descriptor.suffix(32))
    defer { wipe(&raw) }
    var plain = try AES.GCM.open(AES.GCM.SealedBox(combined: bytes),
                                 using: SymmetricKey(data: raw), authenticating: aad(id))
    guard (1...Self.limit).contains(plain.count) else {
      wipe(&plain)
      throw ProtectedError.unavailable
    }
    return plain
  }

  func stage(_ plain: Data) throws -> (Data, Data) {
    guard (1...Self.limit).contains(plain.count) else { throw ProtectedError.unavailable }
    let id = UUID().uuidString
    let key = SymmetricKey(size: .bits256)
    guard let bytes = try AES.GCM.seal(plain, using: key, authenticating: aad(id)).combined,
          bytes.count == plain.count + 28 else { throw ProtectedError.unavailable }
    try box.current()
    let fd = openat(box.directory, id, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw ProtectedError.unavailable }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try DeviceBox.check(fd, parent: box.directory, name: id)
      try file.write(contentsOf: bytes)
      guard fcntl(fd, F_FULLFSYNC) == 0,
            try DeviceBox.check(fd, parent: box.directory, name: id) == bytes.count else {
        throw ProtectedError.unavailable
      }
      try file.close()
      guard fsync(box.directory) == 0, try load(id) == bytes else {
        throw ProtectedError.unavailable
      }
    } catch {
      try? file.close()
      unlinkat(box.directory, id, 0)
      throw ProtectedError.unavailable
    }
    var descriptor = Data([1])
    descriptor.append(contentsOf: id.utf8)
    key.withUnsafeBytes { descriptor.append(contentsOf: $0) }
    guard try name(descriptor) == id else { throw ProtectedError.unavailable }
    return (descriptor, hash(bytes))
  }

  func discard(_ descriptor: Data) {
    guard let id = try? name(descriptor), (try? box.current()) != nil else { return }
    _ = unlinkat(box.directory, id, 0)
  }
}

private enum DeviceProof {
  typealias Key = SecureEnclave.P256.Signing.PrivateKey

  static func load(_ box: DeviceBox, expected: Data?) throws -> Key? {
    guard var blob = try box.read(.proof) else {
      guard expected == nil else { throw ProtectedError.unavailable }
      return nil
    }
    defer { wipe(&blob) }
    let key = try Key(dataRepresentation: blob, authenticationContext: silentContext())
    let point = key.publicKey.x963Representation
    guard point.count == 65, point.first == 4, point == expected else {
      throw ProtectedError.unavailable
    }
    return key
  }

  static func generate() throws -> Key {
    guard SecureEnclave.isAvailable,
          let acl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .privateKeyUsage, nil
          ) else { throw ProtectedError.unavailable }
    return try Key(accessControl: acl, authenticationContext: silentContext())
  }

  private static let entryPaths = [
    "startAuth": "/v1/auth/start", "sendOTP": "/v1/auth/otp/send",
    "checkOTP": "/v1/auth/otp/check", "register": "/v1/auth/register",
    "createQR": "/v1/auth/qr", "approveQR": "/v1/auth/qr/approve",
    "claimQR": "/v1/auth/qr/claim", "cancelAuth": "/v1/auth/cancel",
    "unlock": "/v1/access/unlock", "restart": "/v1/account/restarts",
    "beginEdit": "/v1/profile/edits", "changeIdentity": "/v1/profile",
    "refreshLocked": "/v1/access/control", "restartAccount": "/v1/account/restarts/commit"
  ]

  private static func entryHeaders(_ op: String, session: Bool, flow: Bool, receipt: Bool) -> Bool {
    switch op {
    case "startAuth", "createQR", "claimQR": return !session && !flow && !receipt
    case "sendOTP", "checkOTP", "register", "cancelAuth": return !session && flow && !receipt
    case "approveQR", "beginEdit", "refreshLocked": return session && !flow && !receipt
    case "changeIdentity": return session && flow && !receipt
    case "unlock": return session != flow && !receipt
    case "restart", "restartAccount": return !session && !flow && receipt
    default: return false
    }
  }

  private static func header(_ value: String, limit: Int) throws {
    guard (1...limit).contains(value.utf8.count),
          value.utf8.allSatisfy({ (33...126).contains($0) && $0 != 44 }) else {
      throw ProtectedError.unavailable
    }
  }

  static func target(_ uri: String) throws {
    guard (1...8192).contains(uri.utf8.count),
          uri.utf8.allSatisfy({ (33...126).contains($0) }),
          uri.hasPrefix("https://"),
          let parts = URLComponents(string: uri), parts.scheme == "https",
          parts.user == nil, parts.password == nil, parts.fragment == nil,
          let host = parts.host, !host.isEmpty,
          let url = parts.url, url.absoluteString.utf8.elementsEqual(uri.utf8),
          parts.string?.utf8.elementsEqual(uri.utf8) == true else {
      throw ProtectedError.unavailable
    }
    let authority = uri.dropFirst(8).prefix { $0 != "/" && $0 != "?" }
    guard !authority.isEmpty, !authority.hasSuffix(":"),
          !authority.contains("@"), !authority.contains("%"),
          !authority.contains("\\"),
          parts.port.map({ (1...65535).contains($0) }) ?? true else {
      throw ProtectedError.unavailable
    }
    let portSuffix: Substring
    if authority.first == "[" {
      guard let end = authority.firstIndex(of: "]"),
            authority[..<end].contains(":"),
            authority.dropFirst().prefix(while: { $0 != "]" }).allSatisfy({
              $0.isHexDigit || $0 == ":" || $0 == "."
            }) else { throw ProtectedError.unavailable }
      portSuffix = authority[authority.index(after: end)...]
    } else {
      let name = authority.prefix { $0 != ":" }
      guard !name.isEmpty, name.utf8.elementsEqual(host.utf8) else {
        throw ProtectedError.unavailable
      }
      let domain = name.last == "." ? name.dropLast() : name
      let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
      guard !labels.isEmpty, labels.allSatisfy({ label in
        !label.isEmpty && label.first != "-" && label.last != "-" &&
          label.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
            (97...122).contains($0) || $0 == 45 })
      }) else { throw ProtectedError.unavailable }
      if labels.count > 1, let last = labels.last, let first = last.first, first.isNumber {
        guard labels.count == 4, labels.allSatisfy({ UInt8($0) != nil }) else {
          throw ProtectedError.unavailable
        }
      }
      portSuffix = authority.dropFirst(name.count)
    }
    if !portSuffix.isEmpty {
      let digits = portSuffix.dropFirst()
      guard portSuffix.first == ":", !digits.isEmpty,
            digits.utf8.allSatisfy({ (48...57).contains($0) }),
            let port = Int(digits), (1...65535).contains(port), parts.port == port else {
        throw ProtectedError.unavailable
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

  // Only the protected signer calls this. The authority independently binds
  // the transcript digest to its exact operation, credentials and journal row.
  static func sign(key: Key, origin: String, seconds: Int64,
                   family: String, operation: String, method: String, uri: String,
                   idempotencyKey: String, body: String, bearer: String?,
                   flow: String?, receipt: String?,
                   permit: (Data, Data, Int64) throws -> Void) throws -> String {
    try target(uri)
    let root = origin.hasSuffix("/") ? String(origin.dropLast()) : origin
    guard uri.hasPrefix(root + "/v1/"), !uri.contains("\\"),
          let path = URLComponents(string: uri)?.percentEncodedPath,
          !path.contains("//"), !path.split(separator: "/").contains(where: {
            $0 == "." || $0 == ".."
          }),
          path.range(of: "%(2e|2f|5c|25)", options: [.regularExpression, .caseInsensitive]) == nil,
          operation.utf8.count <= 64, body.utf8.count <= 4 * 1024 * 1024,
          family.utf8.allSatisfy({ (33...126).contains($0) }),
          operation.utf8.allSatisfy({ (33...126).contains($0) }),
          method.utf8.allSatisfy({ (65...90).contains($0) }),
          (1...253402300799).contains(seconds) else { throw ProtectedError.unavailable }
    switch family {
    case "entry":
      guard let route = entryPaths[operation], uri == root + route,
            method == (operation == "changeIdentity" ? "PATCH" : "POST"),
            !idempotencyKey.isEmpty, !body.isEmpty,
            entryHeaders(operation, session: bearer != nil, flow: flow != nil, receipt: receipt != nil)
      else { throw ProtectedError.unavailable }
    case "session":
      guard operation.isEmpty, ["GET", "POST", "PATCH", "PUT", "DELETE"].contains(method),
            bearer != nil, flow == nil, receipt == nil,
            method != "GET" || (body.isEmpty && idempotencyKey.isEmpty) else {
        throw ProtectedError.unavailable
      }
    default: throw ProtectedError.unavailable
    }
    if !idempotencyKey.isEmpty { try header(idempotencyKey, limit: 256) }
    if let bearer { try header(bearer, limit: 8192) }
    if let flow { try header(flow, limit: 8192) }
    if let receipt { try header(receipt, limit: 8192) }

    let unix = String(seconds)
    var nonce = try randomBytes()
    defer { wipe(&nonce) }
    let kid = hash(key.publicKey.x963Representation)
    var input = Data("UTDEVICE1".utf8)
    defer { wipe(&input) }
    field("staging", into: &input)
    field(family, into: &input)
    field(operation, into: &input)
    field(method, into: &input)
    field(uri, into: &input)
    field(idempotencyKey, into: &input)
    field(kid, into: &input)
    field(nonce, into: &input)
    field(unix, into: &input)
    hashedField(body, into: &input)
    hashedField(bearer ?? "", into: &input)
    hashedField(flow ?? "", into: &input)
    hashedField(receipt ?? "", into: &input)
    try permit(hash(input), nonce, seconds)
    let signature = try key.signature(for: input)
    guard key.publicKey.isValidSignature(signature, for: input) else {
      throw ProtectedError.unavailable
    }
    var der = signature.derRepresentation
    defer { wipe(&der) }
    guard (8...72).contains(der.count), der.first == 0x30 else { throw ProtectedError.unavailable }
    return "utd1.\(encode(kid)).\(encode(nonce)).\(unix).\(encode(der))"
  }
}

// Required compiled verifier, with no default implementation. Claim binds the
// owner to signed module identities, image/configuration, installation, MC,
// epoch, origin and device rights. Each authorization independently samples
// secure UTC, policy, cancellation, revocation and the signed monotonic heads.
// A missing local item never establishes a new installation. Authorization
// fetches its own state, without accepting candidate local bytes.
//
// advance validates the full staged sealed row, parent chain, live witnesses
// and the single-use transition permit for exactly these frames. publish
// independently authorizes exactly one auxiliary change. Both atomically spend
// their permits and advance the independent head under the same durable lease.
// For MLS, verify both plaintext commitments against the provisioned MLS
// operation as well as the proposed new ciphertext binding or deletion.
// The .sign request must spend the exact operation's signer permit before
// returning, recomputing UTDEVICE1 from protected inputs, nonce and time.
// Revoke also covers partial claims and permanently fences unacknowledged
// outcomes pending independent reconciliation. A crash must have the same
// effect. Revocation must never undo spent rights or committed generations.
protocol EntryRecordAuthority: AnyObject {
  func claim(owner: AnyObject, installation: Data, epoch: Int64) throws -> Bool
  func authorize(_ request: EntryRecord.Request) throws -> EntryRecord.VerifiedHead
  func advance(_ request: EntryRecord.Request, previous: Data?, next: Data) throws -> EntryRecord.VerifiedHead
  func publish(_ request: EntryRecord.Request, previous: EntryRecord.Bindings,
               next: EntryRecord.Bindings) throws -> EntryRecord.VerifiedHead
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

final class EntryRecord {
  struct Snapshot {
    let revision: Int64
    let anchor: Data
  }

  // The independent provider retains history, including signed tombstones.
  // Never pass a key, credential, plaintext MLS record or signer handle here.
  struct Bindings: Equatable {
    let catalog: Data?       // canonical revision.digest
    let point: Data?         // X9.63 P-256 public point
    let mls: Data?           // SHA-256 of exact AES-GCM combined ciphertext
  }

  enum Use {
    case open, read, live, advance, transition, confirm
    case catalogCommit, catalogRead, provision, proof, mlsRead
    case mlsSwap(previous: Data?, replacement: Data?)
    case sign(transcript: Data, nonce: Data, seconds: Int64)
  }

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

  // Request identity only correlates a call. It cannot establish trust.
  // Revision zero and nil frame require signed never-provisioned genesis.
  struct VerifiedHead {
    let request: Request
    let platform: String
    let installation: Data
    let epoch: Int64
    let revision: Int64
    let frame: Data?
    let release: MacRelease
    let bindings: Bindings
    let trustedNow: Date
  }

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
  private static let magic: [UInt8] = [0x55, 0x45, 0x52, 1]
  private static let header = 54
  fileprivate static let limit: Int64 = 9007199254740991

  let epoch: Int64
  private let owner = NSObject()
  private let authority: EntryRecordAuthority
  private var identity: Data
  private var floor: Data?
  private var box: DeviceBox?
  private var release: MacRelease?
  private var bindings = Bindings(catalog: nil, point: nil, mls: nil)
  private var catalog: CatalogSeal?
  private var clock = Date(timeIntervalSince1970: 0)
  private var busy = false
  private var closed = false
  private var uncertain = false

  private init(installation: Data, epoch: Int64, authority: EntryRecordAuthority) {
    self.identity = installation
    self.epoch = epoch
    self.authority = authority
  }

  static func open(installation: Data, epoch: Int64,
                   authority: EntryRecordAuthority) throws -> EntryRecord {
    guard nonzero(installation), (1...limit).contains(epoch), SecureEnclave.isAvailable else {
      throw ProtectedError.unavailable
    }
    let record = EntryRecord(installation: Data([UInt8](installation)), epoch: epoch,
                             authority: authority)
    try record.start()
    return record
  }

  private func start() throws {
    try guarded(opening: true) {
      guard try authority.claim(owner: owner, installation: identity, epoch: epoch) else {
        throw ProtectedError.unavailable
      }
      try checkpoint()
      // A failed cold-start comparison may indicate missing or restored
      // protected material. Reconcile independently before another launch.
      uncertain = true
      let request = Request(owner: owner, use: .open)
      let head = try authority.authorize(request)
      try checkpoint()
      guard head.request === request, head.platform == "MC", head.installation == identity,
            head.epoch == epoch, try revisionOf(head.frame) == head.revision else {
        throw ProtectedError.unavailable
      }
      let group = try head.release.validate()
      journalGroup = group
      release = head.release
      bindings = head.bindings
      floor = head.frame
      try verify(request, head, expected: floor, state: bindings)
      try checkpoint()
      let store = try DeviceBox.open(group: group)
      box = store
      try verifyStored(floor)
      if let prior = bindings.catalog { _ = try CatalogSeal.revision(prior) }
      guard try store.read(.catalog) == bindings.catalog else { throw ProtectedError.unavailable }
      _ = try DeviceProof.load(store, expected: bindings.point)
      var descriptor = try store.read(.mls)
      defer { Self.clear(&descriptor) }
      let mls = MlsBox(box: store, installation: identity, epoch: epoch)
      _ = try mls.ciphertext(descriptor, expected: bindings.mls)
      _ = try sample(.confirm)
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
    } catch { return false }
  }

  func advance(expectedRevision: Int64, anchor: Data) throws -> Int64 {
    try guarded {
      guard expectedRevision >= 0, expectedRevision < Self.limit, anchor.count == 44 else {
        throw ProtectedError.unavailable
      }
      let revision = expectedRevision + 1
      var next = Data(Self.magic)
      next.append(identity)
      withUnsafeBytes(of: epoch.bigEndian) { next.append(contentsOf: $0) }
      withUnsafeBytes(of: revision.bigEndian) { next.append(contentsOf: $0) }
      withUnsafeBytes(of: UInt16(anchor.count).bigEndian) { next.append(contentsOf: $0) }
      next.append(anchor)
      guard try revisionOf(next) == revision, try sample(.advance) == expectedRevision else {
        throw ProtectedError.unavailable
      }
      let previous = floor
      uncertain = true
      let digest = try journalTransition(previous, next)
      let request = Request(owner: owner, use: .transition, journalDigest: digest)
      try checkpoint()
      let result = try authority.advance(request, previous: previous, next: next)
      try verify(request, result, expected: next, state: bindings)
      // The issuer may have invalidated a staged part during advance.
      guard try journalTransition(previous, next) == digest else { throw ProtectedError.unavailable }
      try checkpoint()
      try store().swap(.entry, expected: previous, next: next)
      try verifyStored(next)
      _ = try journalTransition(previous, next)
      floor = next
      _ = try sample(.confirm)
      _ = try journalTransition(previous, next)
      try verifyStored(next)
      journalStaged = nil
      return revision
    }
  }

  func commitCatalog(_ body: Data, signature: Data) throws -> Data {
    try verifyCatalog(body, signature: signature, commit: true)
  }

  func readCatalog(_ body: Data, signature: Data) throws -> Data {
    try verifyCatalog(body, signature: signature, commit: false)
  }

  private func verifyCatalog(_ body: Data, signature: Data, commit: Bool) throws -> Data {
    try guarded {
      guard (1...8192).contains(body.count), signature.count == 64, let release else {
        throw ProtectedError.unavailable
      }
      let bytes = Data([UInt8](body))
      let candidate = try CatalogSeal(bytes, signature: Data([UInt8](signature)), release: release)
      _ = try sample(commit ? .catalogCommit : .catalogRead)
      let prior = bindings.catalog
      guard candidate.valid(at: clock), try store().read(.catalog) == prior else {
        throw ProtectedError.unavailable
      }
      if prior != candidate.floor {
        guard commit else { throw ProtectedError.unavailable }
        if let prior {
          guard try CatalogSeal.revision(prior) < CatalogSeal.revision(candidate.floor) else {
            throw ProtectedError.unavailable
          }
        }
        let proposed = Bindings(catalog: candidate.floor, point: bindings.point, mls: bindings.mls)
        try publish(.catalogCommit, proposed) {
          guard candidate.valid(at: clock) else { throw ProtectedError.unavailable }
          try store().swap(.catalog, expected: prior, next: candidate.floor)
        }
      }
      _ = try sample(.confirm)
      guard candidate.valid(at: clock), try store().read(.catalog) == candidate.floor else {
        throw ProtectedError.unavailable
      }
      catalog = candidate
      return bytes
    }
  }

  // Provisioning returns only the public point. Absence of an enrolled key is
  // a hard failure, even if the local Keychain now appears pristine.
  func provisionProof() throws -> Data {
    try guarded {
      _ = try sample(.provision)
      let box = try store()
      if let key = try DeviceProof.load(box, expected: bindings.point) {
        _ = try sample(.confirm)
        return key.publicKey.x963Representation
      }
      let key = try DeviceProof.generate()
      let point = key.publicKey.x963Representation
      guard point.count == 65, point.first == 4 else { throw ProtectedError.unavailable }
      let proposed = Bindings(catalog: bindings.catalog, point: point, mls: bindings.mls)
      try publish(.provision, proposed) {
        var blob = key.dataRepresentation
        defer { wipe(&blob) }
        try store().swap(.proof, expected: nil, next: blob)
      }
      guard try DeviceProof.load(box, expected: point) != nil else {
        throw ProtectedError.unavailable
      }
      _ = try sample(.confirm)
      return point
    }
  }

  func sign(family: String, operation: String, method: String, uri: String,
            idempotencyKey: String, body: String, bearer: String? = nil,
            flow: String? = nil, receipt: String? = nil) throws -> String {
    try guarded {
      _ = try sample(.proof)
      try requireCatalog()
      guard let release, let key = try DeviceProof.load(store(), expected: bindings.point) else {
        throw ProtectedError.unavailable
      }
      let signed = try DeviceProof.sign(
        key: key, origin: release.origin, seconds: Int64(clock.timeIntervalSince1970),
        family: family, operation: operation, method: method, uri: uri,
        idempotencyKey: idempotencyKey, body: body, bearer: bearer, flow: flow, receipt: receipt
      ) { digest, nonce, seconds in
        uncertain = true
        _ = try sample(.sign(transcript: digest, nonce: nonce, seconds: seconds))
        try requireCatalog()
        try checkpoint()
      }
      _ = try sample(.confirm)
      try requireCatalog()
      guard try DeviceProof.load(store(), expected: bindings.point) != nil else {
        throw ProtectedError.unavailable
      }
      return signed
    }
  }

  func readMls() throws -> Data? {
    try guarded {
      _ = try sample(.mlsRead)
      try requireCatalog()
      let box = try store()
      let mls = MlsBox(box: box, installation: identity, epoch: epoch)
      var descriptor = try box.read(.mls)
      defer { Self.clear(&descriptor) }
      var value = try mls.read(descriptor, expected: bindings.mls)
      var keep = false
      defer { if !keep { Self.clear(&value) } }
      _ = try sample(.confirm)
      try requireCatalog()
      guard try box.read(.mls) == descriptor else { throw ProtectedError.unavailable }
      keep = true
      return value
    }
  }

  func swapMls(expected: Data?, next: Data?) throws -> Bool {
    try guarded {
      guard expected.map({ (1...MlsBox.limit).contains($0.count) }) ?? true,
            next.map({ (1...MlsBox.limit).contains($0.count) }) ?? true, expected != next else {
        throw ProtectedError.unavailable
      }
      var previous = expected.map { Data([UInt8]($0)) }, replacement = next.map { Data([UInt8]($0)) }
      defer { Self.clear(&previous); Self.clear(&replacement) }
      let use = Use.mlsSwap(previous: previous.map(hash), replacement: replacement.map(hash))
      _ = try sample(use)
      try requireCatalog()
      let box = try store()
      let mls = MlsBox(box: box, installation: identity, epoch: epoch)
      var old = try box.read(.mls)
      defer { Self.clear(&old) }
      var current = try mls.read(old, expected: bindings.mls)
      defer { Self.clear(&current) }
      guard current == previous else {
        _ = try sample(.confirm)
        try requireCatalog()
        return false
      }
      Self.clear(&current)
      var staged: Data?
      defer { Self.clear(&staged) }
      var digest: Data?
      if let replacement { (staged, digest) = try mls.stage(replacement) }
      let proposed = Bindings(catalog: bindings.catalog, point: bindings.point, mls: digest)
      try publish(use, proposed) {
        try requireCatalog()
        if let staged {
          try store().swap(.mls, expected: old, next: staged)
        } else if let old {
          try store().clearMls(expected: old)
        } else { throw ProtectedError.unavailable }
      }
      guard try box.read(.mls) == staged else { throw ProtectedError.unavailable }
      var actual = try mls.read(staged, expected: bindings.mls)
      defer { Self.clear(&actual) }
      guard actual == replacement else { throw ProtectedError.unavailable }
      _ = try sample(.confirm)
      try requireCatalog()
      if let old { mls.discard(old) }
      return true
    }
  }

  private static func clear(_ value: inout Data?) {
    if let start = value?.startIndex, let end = value?.endIndex {
      value?.resetBytes(in: start..<end)
      value = nil
    }
  }

  private func requireCatalog() throws {
    guard let catalog, catalog.valid(at: clock), catalog.floor == bindings.catalog,
          try store().read(.catalog) == catalog.floor else { throw ProtectedError.unavailable }
  }

  private func store() throws -> DeviceBox {
    try checkpoint()
    guard let box else { throw ProtectedError.unavailable }
    try box.current()
    return box
  }

  private func publish(_ use: Use, _ proposed: Bindings, write: () throws -> Void) throws {
    guard proposed != bindings else { throw ProtectedError.unavailable }
    try verifyStored(floor)
    let request = Request(owner: owner, use: use)
    uncertain = true
    let result = try authority.publish(request, previous: bindings, next: proposed)
    try verify(request, result, expected: floor, state: proposed)
    try verifyStored(floor)
    try write()
    try checkpoint()
    bindings = proposed
  }

  private func sample(_ use: Use) throws -> Int64 {
    let expected = floor
    try verifyStored(expected)
    let request = Request(owner: owner, use: use)
    let result = try authority.authorize(request)
    try verify(request, result, expected: expected, state: bindings)
    try verifyStored(expected)
    return result.revision
  }

  private func verify(_ request: Request, _ head: VerifiedHead,
                      expected: Data?, state: Bindings) throws {
    try checkpoint()
    let time = head.trustedNow.timeIntervalSince1970
    guard head.request === request, head.platform == "MC", head.epoch == epoch,
          head.release == release, head.installation == identity,
          head.frame == expected, head.revision == (try revisionOf(expected)),
          head.bindings == state, time.isFinite, time >= 1, time < 253402300800,
          head.trustedNow >= clock,
          catalog?.valid(at: head.trustedNow) ?? true else {
      uncertain = true
      throw ProtectedError.unavailable
    }
    clock = head.trustedNow
  }

  private func verifyStored(_ expected: Data?) throws {
    guard try store().read(.entry) == expected else {
      uncertain = true
      throw ProtectedError.unavailable
    }
    try checkpoint()
  }

  // UER1 + installation digest + epoch + revision + opaque length.
  // This ledger accepts exactly the ULE1 anchor, including the same BE
  // revision and one nonzero immutable 32-byte locator. No credential payload.
  private func revisionOf(_ frame: Data?) throws -> Int64 {
    guard let frame else { return 0 }
    guard frame.count == Self.header + 44 else { throw ProtectedError.unavailable }
    let bytes = [UInt8](frame)
    let generation = bytes[36..<44].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    let value = bytes[44..<52].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    guard bytes.prefix(4).elementsEqual(Self.magic),
          bytes[4..<36].elementsEqual(identity), generation == UInt64(epoch),
          let revision = Int64(exactly: value), (1...Self.limit).contains(revision),
          bytes[52] == 0, bytes[53] == 44,
          bytes[54..<58].elementsEqual([0x55, 0x4c, 0x45, 1]),
          bytes[58..<66].elementsEqual(bytes[44..<52]),
          bytes[66...].contains(where: { $0 != 0 }) else { throw ProtectedError.unavailable }
    return revision
  }

  // ResidentJournal uses immutable, device-only Keychain items. No path,
  // sync, backup, mutable descriptor, key material or plaintext row. The
  // account is scoped to this installation and epoch across owner changes.
  // Each nonempty packet reserves part 0 exactly once. A final descriptor
  // commits its length and digest only after every part has been added.
  // EntryRecord member declarations. Access is serialized by guarded.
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
        throw ProtectedError.unavailable
      }
      return Data(bytes: base, count: bytes.count)
    }
  }

  private func journalLocator(_ source: Data) throws -> Data {
    guard source.count == 32 else { throw ProtectedError.unavailable }
    let locator = try journalCopy(source)
    guard locator.contains(where: { $0 != 0 }) else { throw ProtectedError.unavailable }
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
      throw ProtectedError.unavailable
    }
    let previous = raw.subdata(in: 9..<107)
    let next = raw.subdata(in: 107..<Self.journalHeader)
    let number = try revisionOf(next)
    guard next.suffix(32) == locator else { throw ProtectedError.unavailable }
    if raw[4] == 0 {
      guard number == 1, previous.allSatisfy({ $0 == 0 }) else { throw ProtectedError.unavailable }
    } else {
      guard try revisionOf(previous) == number - 1, previous.suffix(32) != locator else {
        throw ProtectedError.unavailable
      }
    }
    return JournalStamp(locator: locator, previous: raw[4] == 0 ? nil : previous,
                        next: next, digest: digest)
  }

  private func journalQuery(_ account: String) throws -> [String: Any] {
    try checkpoint()
    _ = try store()
    guard let group = journalGroup else { throw ProtectedError.unavailable }
    let context = LAContext()
    context.interactionNotAllowed = true
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecUseDataProtectionKeychain as String: true,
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
          SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw ProtectedError.unavailable }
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
      throw ProtectedError.unavailable
    }
    try checkpoint()
    return bytes
  }

  private func journalStore(_ stamp: JournalStamp, _ packet: Data) throws {
    let account = journalAccount(stamp.locator)
    let query = try journalQuery(account)
    guard SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound else {
      throw ProtectedError.unavailable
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
          length <= Self.journalLimit else { throw ProtectedError.unavailable }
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
          try journalItem(account, 36) == descriptor else { throw ProtectedError.unavailable }
    return stamp
  }

  private func journalVerify(_ stamp: JournalStamp, _ bytes: Data, _ use: JournalUse) throws {
    let request = JournalRequest(owner, identity, epoch, use, stamp.locator, stamp.previous,
                                 stamp.next, bytes)
    try checkpoint()
    let result = try authority.journal(request)
    try checkpoint()
    guard result.request === request, result.digest == stamp.digest else {
      throw ProtectedError.unavailable
    }
  }

  // The compiled adapter maps its resident to the private token captured
  // by claim. No method returns a token, key, credential or open capability.
  func appendJournal(owner captured: AnyObject, locator: Data, encrypted: Data) throws -> Bool {
    try guarded {
      guard captured === owner, encrypted.count > Self.journalHeader,
            encrypted.count - Self.journalHeader <= Self.journalLimit else {
        throw ProtectedError.unavailable
      }
      let key = try journalLocator(locator)
      let bytes = try journalCopy(encrypted)
      let stamp = try journalStamp(bytes, key, bytes.count, Data(SHA256.hash(data: bytes)))
      guard stamp.previous == floor, key != journalStaged?.locator else { throw ProtectedError.unavailable }
      uncertain = true
      _ = try sample(.live)
      try journalVerify(stamp, bytes, .append)
      _ = try sample(.live)
      try journalStore(stamp, bytes)
      let checked = try journalParts(key) { offset, part in
        guard offset <= bytes.count, part.count <= bytes.count - offset,
              part.elementsEqual(bytes[offset..<(offset + part.count)]) else {
          throw ProtectedError.unavailable
        }
      }
      guard checked == stamp else { throw ProtectedError.unavailable }
      try journalVerify(stamp, bytes, .confirm)
      _ = try sample(.live)
      guard try journalParts(key, receive: { _, _ in }) == stamp else { throw ProtectedError.unavailable }
      try checkpoint()
      journalStaged = stamp
      return true
    }
  }

  func readJournal(owner captured: AnyObject, locator: Data) throws -> Data {
    try guarded {
      guard captured === owner else { throw ProtectedError.unavailable }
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
        throw ProtectedError.unavailable
      }
      try journalVerify(stamp, bytes, .read)
      _ = try sample(.live)
      guard try journalParts(key, receive: { _, _ in }) == stamp else { throw ProtectedError.unavailable }
      try checkpoint()
      return bytes
    }
  }

  // This check is synchronous and has no issuer callback between the
  // publication decision and authority.advance. The authority must still
  // spend the exact live permit and validate the independent signed head.
  private func journalTransition(_ previous: Data?, _ next: Data) throws -> Data {
    guard let stamp = journalStaged, stamp.previous == previous, stamp.next == next else {
      throw ProtectedError.unavailable
    }
    let durable = try journalParts(stamp.locator) { _, _ in }
    guard durable == stamp else { throw ProtectedError.unavailable }
    return stamp.digest
  }

  private func checkpoint() throws {
    try Self.slot.locked {
      guard Self.slot.active === owner, busy, !closed else { throw ProtectedError.unavailable }
    }
  }

  // No external code executes under the gate. Recursion poisons this owner
  // while the outermost frame retains its slot through final revocation.
  private func guarded<T>(opening: Bool = false, _ body: () throws -> T) throws -> T {
    try Self.slot.locked {
      if opening {
        guard !Self.slot.fenced, Self.slot.active == nil else { throw ProtectedError.unavailable }
        Self.slot.active = owner
      }
      guard Self.slot.active === owner, !closed else { throw ProtectedError.unavailable }
      if busy {
        closed = true
        throw ProtectedError.unavailable
      }
      busy = true
    }
    do {
      let result = try body()
      try Self.slot.locked {
        guard Self.slot.active === owner, busy, !closed else { throw ProtectedError.unavailable }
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
      throw ProtectedError.unavailable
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
    box = nil
    release = nil
    catalog = nil
    bindings = Bindings(catalog: nil, point: nil, mls: nil)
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
  mutating func field() throws -> Data? {
    let count = try number(2)
    return count == 0 ? nil : try take(Int(count))
  }
}

// Supply pins from immutable, independently authenticated provisioning.
// image is the release measurement covering modules, catalog and config.
// The signer pin is SHA256 of the Apple signing certificate, never a team
// name read from a caller. The locally measured executable and application
// identifier are also bound into the image slot of the signed prefix.
struct JournalPins {
  fileprivate let identity, point, prefix: Data
  fileprivate let epoch: Int64
  fileprivate let issuer: P256.Signing.PublicKey
  fileprivate let release: MacRelease

  init(installation: Data, epoch: Int64, image: Data, executable: Data, signer: Data,
       devicePoint: Data, issuerSPKI: Data, release: MacRelease) throws {
    let release = MacRelease(team: release.team, identifier: release.identifier,
      codeHash: residentCopy(release.codeHash), build: release.build, origin: release.origin,
      catalogKey: residentCopy(release.catalogKey), catalogDigest: residentCopy(release.catalogDigest))
    let applicationIdentifier = try release.validate(), origin = release.origin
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
    try imageSlot.field(release.codeHash)
    try imageSlot.field(release.catalogKey)
    try imageSlot.field(release.catalogDigest)
    self.release = release
    var header = JournalWire()
    for value in ["app.ultratel.resident.v1", "staging", "MC", "0.5.0+5", origin] {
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
  private var bindings: EntryRecord.Bindings?
  private var auxiliary: Data?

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
                                        packet: Data? = nil, advance: Bool = false, auxiliaryBody: Data? = nil) throws -> JournalReceipt {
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
    if let auxiliaryBody { try request.field(auxiliaryBody) }
    let start = mach_continuous_time()
    if !terminal {
      _ = try earliest?.remaining(start)
      try active()
    }
    let returned = try exchange(residentCopy(request.data), packet)
    guard (33...379).contains(returned.count) else { throw ResidentDenied.unavailable }
    let response = residentCopy(returned)
    var input = JournalReader(data: response)
    let serial = try input.number(), at = try input.number(), until = try input.number()
    let head: Data?
    switch try input.number(1) {
    case 1: head = nil
    case 2: head = try input.take(98)
    default: throw ResidentDenied.unavailable
    }
    // Only MC_STATE extends the reply, immediately before the DER
    // signature, with three optional u16 fields from the independent head.
    var reported: EntryRecord.Bindings?
    if operation == "MC_STATE" {
      reported = try EntryRecord.Bindings(catalog: input.field(), point: input.field(), mls: input.field())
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
      if let reported {
        guard reported.point == pins.point, reported.mls.map(residentID) ?? true,
              bindings == nil || bindings == reported else { throw ResidentDenied.unavailable }
        if let catalog = reported.catalog { _ = try CatalogSeal.revision(catalog) }
        bindings = reported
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
    guard let bindings else { throw ResidentDenied.unavailable }
    return EntryRecord.VerifiedHead(request: request, platform: "MC", installation: pins.identity,
      epoch: pins.epoch, revision: try revision(current), frame: current, release: pins.release,
      bindings: bindings, trustedNow: Date(timeIntervalSince1970: Double(utc) / 1_000_000))
  }

  func authorize(_ request: EntryRecord.Request) throws -> EntryRecord.VerifiedHead {
    guard try request.owner === owner(), request.journalDigest == nil else {
      throw ResidentDenied.unavailable
    }
    switch request.use {
    case .open:
      try issue("OPEN")
      try issue("MC_STATE")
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
        guard phase == .empty else { throw ResidentDenied.unavailable }
        try issue("MC_STATE")
        try issue("CONFIRM")
        auxiliary = nil
        dirty = false
      }
    case .transition: throw ResidentDenied.unavailable
    default:
      guard phase == .empty, let bindings else { throw ResidentDenied.unavailable }
      let (name, argument) = try auxiliaryUse(request.use)
      let encoded = try auxiliaryBytes(bindings, nil, argument)
      if name == "SIGN" { dirty = true }
      try issue("MC_" + name, auxiliaryBody: encoded)
      auxiliary = residentDigest(Data(name.utf8) + encoded)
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

  // MC_* requests other than MC_STATE append one u16 field containing
  // current bindings, proposed bindings and operation-specific arguments.
  // Each binding is field(catalog), field(point), field(MLS digest).
  // The measured signer checks the live auxiliary heads independently.
  // SIGN must recompute UTDEVICE1 and consume its permit. PUBLISH_MLS
  // checks the plaintext commitments AND the new ciphertext or tombstone.
  private func auxiliaryBytes(_ previous: EntryRecord.Bindings, _ next: EntryRecord.Bindings?,
                              _ argument: Data) throws -> Data {
    var input = JournalWire()
    for value in [previous, next] {
      try input.field(value?.catalog)
      try input.field(value?.point)
      try input.field(value?.mls)
    }
    try input.field(argument)
    return input.data
  }

  private func auxiliaryUse(_ use: EntryRecord.Use) throws -> (String, Data) {
    var argument = JournalWire()
    switch use {
    case .catalogCommit: return ("CATALOG_COMMIT", Data())
    case .catalogRead: return ("CATALOG_READ", Data())
    case .provision: return ("PROVISION", Data())
    case .proof: return ("PROOF", Data())
    case .mlsRead: return ("MLS_READ", Data())
    case .mlsSwap(let before, let after):
      guard before != after, before.map(residentID) ?? true, after.map(residentID) ?? true else {
        throw ResidentDenied.unavailable
      }
      try argument.field(before)
      try argument.field(after)
      return ("MLS", argument.data)
    case .sign(let transcript, let nonce, let seconds):
      guard residentID(transcript), residentID(nonce), seconds == utc / 1_000_000 else {
        throw ResidentDenied.unavailable
      }
      argument.data.append(transcript)
      argument.data.append(nonce)
      argument.integer(seconds)
      return ("SIGN", argument.data)
    default: throw ResidentDenied.unavailable
    }
  }

  func publish(_ request: EntryRecord.Request, previous: EntryRecord.Bindings,
               next: EntryRecord.Bindings) throws -> EntryRecord.VerifiedHead {
    guard try request.owner === owner(), request.journalDigest == nil, phase == .empty,
          previous == bindings, next != previous, next.point == pins.point else {
      throw ResidentDenied.unavailable
    }
    let (name, argument) = try auxiliaryUse(request.use)
    let original = try auxiliaryBytes(previous, nil, argument)
    guard auxiliary == residentDigest(Data(name.utf8) + original) else { throw ResidentDenied.unavailable }
    switch request.use {
    case .catalogCommit:
      guard let floor = next.catalog, next.mls == previous.mls,
            next.point == previous.point, try CatalogSeal.revision(floor) >
              (previous.catalog.map { try CatalogSeal.revision($0) } ?? 0) else {
        throw ResidentDenied.unavailable
      }
    case .mlsSwap(let before, let after):
      guard next.catalog == previous.catalog, next.point == previous.point,
            (before == nil) == (previous.mls == nil), (after == nil) == (next.mls == nil),
            next.mls.map(residentID) ?? true else { throw ResidentDenied.unavailable }
    default:
      // The resident requires an existing enrolled device point on open.
      // First key provisioning is a separate measured enrollment ceremony.
      throw ResidentDenied.unavailable
    }
    auxiliary = nil
    dirty = true
    try issue("MC_PUBLISH_" + name, auxiliaryBody: auxiliaryBytes(previous, next, argument))
    bindings = next
    return try head(request)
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
    let record = try EntryRecord.open(installation: pins.identity, epoch: pins.epoch, authority: authority)
    do {
      // MC_STATE has already required the independent, provisioned
      // point and EntryRecord.open compared the actual enclave key.
      guard try record.provisionProof() == pins.point else { throw ResidentDenied.unavailable }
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

  func commitCatalog(_ body: Data, signature: Data) throws -> Data {
    try run { try record.commitCatalog(body, signature: signature) }
  }
  func readCatalog(_ body: Data, signature: Data) throws -> Data {
    try run { try record.readCatalog(body, signature: signature) }
  }
  func readMls() throws -> Data? { try run { try record.readMls() } }
  func swapMls(expected: Data?, next: Data?) throws -> Bool {
    try run { try record.swapMls(expected: expected, next: next) }
  }
  func provisionProof() throws -> Data { try run { try record.provisionProof() } }
  func sign(family: String, operation: String, method: String, uri: String,
            idempotencyKey: String, body: String, bearer: String? = nil,
            flow: String? = nil, receipt: String? = nil) throws -> String {
    try run {
      try record.sign(family: family, operation: operation, method: method, uri: uri,
        idempotencyKey: idempotencyKey, body: body, bearer: bearer, flow: flow, receipt: receipt)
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
