#pragma once

#include "entry_record.h"

#include <shlobj.h>
#include <winternl.h>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

namespace ultratel::wn {

// Private to EntryRecord. The only persistent name is a fixed-width hex
// locator. Neither paths nor storage handles are accepted from the caller.
// URJ1 already contains issuer ciphertext. No local key, plaintext projection
// or authorization is derived from these bytes.
class EntryRecord::Journal final {
  static constexpr size_t kParent = 9;
  static constexpr size_t kRecord = kHeader + 44;
  static constexpr size_t kNext = kParent + kRecord;
  static constexpr size_t kPrefix = kNext + kRecord;
  static constexpr size_t kLocator = kHeader + 12;
  static constexpr uint64_t kMaximum = 32ULL * 1024 * 1024 + kPrefix;
  static constexpr DWORD kChunk = 65536;
  static_assert(kNext == 107 && kPrefix == 205 && kLocator == 66);

  struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, nullptr)) {}
    ~Handle() { Close(); }
    bool Valid() const { return value && value != INVALID_HANDLE_VALUE; }
    bool Close() noexcept {
      return !Valid() || CloseHandle(std::exchange(value, nullptr)) != FALSE;
    }
  };

  struct Folder {
    PWSTR value = nullptr;
    Folder() = default;
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    ~Folder() { CoTaskMemFree(value); }
  };

  static constexpr DWORD kTraverse =
      FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
  static constexpr DWORD kDirectory =
      kTraverse | FILE_ADD_FILE | READ_CONTROL;
  static constexpr DWORD kWriter =
      FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC;

  // No inherited or ambient grants. OWNER RIGHTS limits the usual implicit
  // owner WRITE_DAC privilege. After creation even the owner gets only read
  // access to the file, and the directory grants no delete-child right.
  class Policy final {
   public:
    Policy() = default;
    Policy(const Policy&) = delete;
    Policy& operator=(const Policy&) = delete;

    bool Build(PSID user, DWORD rights) {
      alignas(SID) BYTE owner_rights[SECURITY_MAX_SID_SIZE]{};
      DWORD size = static_cast<DWORD>(sizeof(owner_rights));
      user_ = user;
      return CreateWellKnownSid(WinCreatorOwnerRightsSid, nullptr,
                                owner_rights, &size) &&
             InitializeAcl(List(), static_cast<DWORD>(sizeof(bytes_)), ACL_REVISION) &&
             AddAccessAllowedAce(List(), ACL_REVISION, rights, user_) &&
             AddAccessAllowedAce(List(), ACL_REVISION, READ_CONTROL, owner_rights) &&
             InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) &&
             SetSecurityDescriptorOwner(&descriptor_, user_, FALSE) &&
             SetSecurityDescriptorDacl(&descriptor_, TRUE, List(), FALSE) &&
             SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED,
                                          SE_DACL_PROTECTED);
    }

    PSECURITY_DESCRIPTOR Descriptor() { return &descriptor_; }

    bool Restrict(HANDLE file) {
      return SetSecurityInfo(file, SE_FILE_OBJECT,
                             DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                             nullptr, nullptr, List(), nullptr) == ERROR_SUCCESS &&
             Check(file);
    }

    bool Check(HANDLE handle) {
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      PSID owner = nullptr;
      PACL acl = nullptr;
      if (GetSecurityInfo(handle, SE_FILE_OBJECT,
                          OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                          &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS)
        return false;
      SECURITY_DESCRIPTOR_CONTROL control{};
      DWORD revision = 0;
      bool valid = descriptor && owner && IsValidSid(owner) && EqualSid(owner, user_) &&
                   GetSecurityDescriptorControl(descriptor, &control, &revision) &&
                   (control & SE_DACL_PROTECTED) && (control & SE_DACL_PRESENT) &&
                   acl && IsValidAcl(acl) && acl->AceCount == List()->AceCount;
      for (DWORD i = 0; valid && i < acl->AceCount; ++i) {
        void* actual = nullptr;
        void* expected = nullptr;
        valid = GetAce(acl, i, &actual) && GetAce(List(), i, &expected);
        if (!valid) break;
        const WORD n = static_cast<ACE_HEADER*>(expected)->AceSize;
        valid = static_cast<ACE_HEADER*>(actual)->AceSize == n &&
                std::memcmp(actual, expected, n) == 0;
      }
      LocalFree(descriptor);
      return valid;
    }

   private:
    PACL List() { return reinterpret_cast<ACL*>(bytes_); }
    alignas(ACL) BYTE bytes_[sizeof(ACL) + 2 * (sizeof(ACCESS_ALLOWED_ACE) +
                                              SECURITY_MAX_SID_SIZE)]{};
    SECURITY_DESCRIPTOR descriptor_{};
    PSID user_ = nullptr;
  };

  // Open one literal component relative to its already verified handle.
  // Never let the object manager resolve a junction, link or mount point.
  // NT create dispositions are FILE_OPEN, FILE_CREATE and FILE_OPEN_IF.
  enum class Mode : ULONG { existing = 1, create = 2, directory = 3 };

  static bool Child(HANDLE parent, std::wstring name, Handle& out, bool directory,
                    Mode mode, DWORD access, Policy* policy = nullptr) {
    if (out.Valid() || name.empty() || name.size() > 255 || name.back() == L'.' ||
        name.back() == L' ' || name.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos)
      return false;
    UNICODE_STRING component{};
    component.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    component.MaximumLength = component.Length;
    component.Buffer = name.data();
    OBJECT_ATTRIBUTES object{};
    object.Length = static_cast<ULONG>(sizeof(object));
    object.RootDirectory = parent;
    object.ObjectName = &component;
    object.Attributes = OBJ_CASE_INSENSITIVE | 0x00001000UL;  // OBJ_DONT_REPARSE
    if (policy) object.SecurityDescriptor = policy->Descriptor();
    const bool writer = mode == Mode::create;
    const ULONG share = writer ? 0UL : directory ? FILE_SHARE_READ | FILE_SHARE_WRITE
                                                 : FILE_SHARE_READ;
    // Native create option bits. Some user-mode SDKs only declare a
    // subset of the filesystem constants in winternl.h.
    constexpr ULONG open_reparse_point = 0x00200000UL;
    constexpr ULONG synchronous_nonalert = 0x00000020UL;
    constexpr ULONG directory_file = 0x00000001UL;
    constexpr ULONG non_directory_file = 0x00000040UL;
    constexpr ULONG write_through = 0x00000002UL;
    const ULONG options = open_reparse_point | synchronous_nonalert |
                          (directory ? directory_file : non_directory_file) |
                          (writer ? write_through : 0UL);
    IO_STATUS_BLOCK result{};
    const NTSTATUS status = NtCreateFile(
        &out.value, access, &object, &result, nullptr, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        share, static_cast<ULONG>(mode), options, nullptr, 0);
    if (status != 0 || !out.Valid()) return false;
    // Disposition, not mere success, proves that the final object is new.
    return (!writer || result.Information == 2UL) &&
           (mode != Mode::existing || result.Information == 1UL);
  }

  static bool Local(HANDLE file, bool directory, BY_HANDLE_FILE_INFORMATION& info) {
    // Reject sparse, offline, pinned, unpinned and recall-on-access objects.
    constexpr DWORD forbidden = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE |
                                FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_TEMPORARY |
                                FILE_ATTRIBUTE_VIRTUAL | 0x00040000UL | 0x00080000UL |
                                0x00100000UL | 0x00400000UL;
    return GetFileType(file) == FILE_TYPE_DISK &&
           GetFileInformationByHandle(file, &info) &&
           !(info.dwFileAttributes & forbidden) &&
           ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory &&
           (directory || info.nNumberOfLinks == 1);
  }

  bool Pin(Handle& directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!directory.Valid() || !Local(directory.value, true, info) ||
        (!path_.empty() && info.dwVolumeSerialNumber != volume_)) return false;
    volume_ = info.dwVolumeSerialNumber;
    path_.emplace_back(std::move(directory));
    return true;
  }

  // Only the process token's unredirected LocalAppData on a fixed NTFS
  // volume. Resolve the drive to its volume GUID before walking. Pin every
  // component without delete sharing for the entire journal operation.
  bool Root(EntryRecord& owner, bool create) {
    Handle token;
    if (!detail::Unlocked() ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE,
                          &token.value)) return false;
    DWORD length = 0;
    if (!GetTokenInformation(token.value, TokenUser, user_,
                             static_cast<DWORD>(sizeof(user_)), &length) ||
        length < sizeof(TOKEN_USER)) return false;
    PSID sid = reinterpret_cast<TOKEN_USER*>(user_)->User.Sid;
    if (!sid || !IsValidSid(sid) || !directory_.Build(sid, kDirectory) ||
        !reader_.Build(sid, FILE_GENERIC_READ) || !writer_.Build(sid, kWriter))
      return false;
    Folder resolved, standard;
    constexpr DWORD flags = KF_FLAG_DONT_VERIFY | KF_FLAG_NO_ALIAS;
    if (SHGetKnownFolderPath(FOLDERID_LocalAppData, flags, token.value,
                             &resolved.value) != S_OK ||
        SHGetKnownFolderPath(FOLDERID_LocalAppData, flags | KF_FLAG_DEFAULT_PATH,
                             token.value, &standard.value) != S_OK ||
        !resolved.value || !standard.value || !token.Close() ||
        CompareStringOrdinal(resolved.value, -1, standard.value, -1, TRUE) != CSTR_EQUAL)
      return false;
    const std::wstring path(resolved.value);
    if (path.size() < 4 || path.substr(1, 2) != L":\\" ||
        !((path[0] >= L'A' && path[0] <= L'Z') ||
          (path[0] >= L'a' && path[0] <= L'z'))) return false;
    const std::wstring drive = path.substr(0, 3);
    wchar_t volume[64]{};
    if (GetDriveTypeW(drive.c_str()) != DRIVE_FIXED ||
        !GetVolumeNameForVolumeMountPointW(drive.c_str(), volume, 64) ||
        GetDriveTypeW(volume) != DRIVE_FIXED) return false;
    Handle root;
    root.value = CreateFileW(volume, kTraverse, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                             nullptr);
    wchar_t system[32]{};
    DWORD features = 0;
    if (!root.Valid() ||
        !GetVolumeInformationByHandleW(root.value, nullptr, 0, nullptr, nullptr,
                                       &features, system, 32) ||
        !(features & FILE_PERSISTENT_ACLS) ||
        CompareStringOrdinal(system, -1, L"NTFS", -1, TRUE) != CSTR_EQUAL ||
        !Pin(root)) return false;
    size_t start = 3;
    for (;;) {
      const auto end = path.find(L'\\', start);
      const bool last = end == std::wstring::npos;
      const DWORD access = kTraverse | (last && create ? FILE_ADD_SUBDIRECTORY : 0UL);
      Handle part;
      if (!Child(Directory(), path.substr(start, end - start), part, true,
                 Mode::existing, access) || !Pin(part)) return false;
      if (last) break;
      start = end + 1;
    }
    Handle folder;
    return owner.Current() &&
           Child(Directory(), L"UltraTel.WN.URJ1", folder, true,
                 create ? Mode::directory : Mode::existing, kDirectory,
                 create ? &directory_ : nullptr) &&
           Pin(folder) && directory_.Check(Directory()) && detail::Unlocked();
  }

  HANDLE Directory() const { return path_.back().value; }

  static std::wstring Name(const Digest& locator) {
    static constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name;
    name.reserve(68);
    for (const BYTE b : locator) {
      name.push_back(hex[b >> 4]);
      name.push_back(hex[b & 15]);
    }
    name += L".urj";
    return name;
  }

  static bool Parse(EntryRecord& owner, Digest locator, const BYTE* prefix,
                    uint64_t size, JournalLink& link) {
    if (!detail::Nonzero(locator) || !prefix || size <= kPrefix || size > kMaximum ||
        std::memcmp(prefix, "URJ\1", 4) || prefix[4] > 1) return false;
    uint32_t count = 0;
    for (size_t i = 5; i < kParent; ++i) count = (count << 8) | prefix[i];
    if (count != size - kPrefix) return false;
    link.next.assign(prefix + kNext, prefix + kPrefix);
    uint64_t next = 0;
    if (!owner.Revision(link.next, next) ||
        std::memcmp(link.next.data() + kLocator, locator.data(), locator.size()))
      return false;
    link.previous.clear();
    if (!prefix[4]) {
      return next == 1 && std::all_of(prefix + kParent, prefix + kNext,
                                       [](BYTE b) { return b == 0; });
    }
    link.previous.assign(prefix + kParent, prefix + kNext);
    uint64_t before = 0;
    return owner.Revision(link.previous, before) && before + 1 == next &&
           std::memcmp(link.previous.data() + kLocator, locator.data(),
                       locator.size()) != 0;
  }

  // Hash in two pieces so even the largest u32 payload plus its 205-byte
  // associated data has no narrowing conversion or truncated digest.
  static bool Fingerprint(const Bytes& bytes, Digest& digest) {
    if (bytes.size() <= kPrefix || bytes.size() > kMaximum) return false;
    detail::Hash hash;
    hash.Raw(bytes.data(), kPrefix);
    hash.Raw(bytes.data() + kPrefix, bytes.size() - kPrefix);
    return hash.Finish(digest) && detail::Nonzero(digest);
  }

  bool Identify(bool fresh = false) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!Local(file_.value, false, info) || info.dwVolumeSerialNumber != volume_ ||
        !directory_.Check(Directory())) return false;
    const uint64_t id = (uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow;
    const uint64_t size = (uint64_t{info.nFileSizeHigh} << 32) | info.nFileSizeLow;
    if (!id || (index_ && index_ != id)) return false;
    index_ = id;
    if (fresh) return size == 0 && writer_.Check(file_.value);
    if (size <= kPrefix || size > kMaximum || (size_ && size != size_) ||
        !(info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) || !reader_.Check(file_.value))
      return false;
    size_ = size;
    return true;
  }

  static bool ReadExact(HANDLE file, BYTE* data, DWORD count) {
    DWORD read = 0;
    return ReadFile(file, data, count, &read, nullptr) && read == count;
  }

  static DWORD Amount(uint64_t left) {
    return left > kChunk ? kChunk : static_cast<DWORD>(left);
  }

  // No retries after short I/O. Sample long operations while never keeping
  // the process gate across a provider callback.
  static bool Progress(EntryRecord& owner, uint64_t offset) {
    return (offset % (8ULL * 1024 * 1024)) ? owner.Held() : owner.Current();
  }

  alignas(TOKEN_USER) BYTE user_[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
  Policy directory_, reader_, writer_;
  std::vector<Handle> path_;
  DWORD volume_ = 0;
  Handle file_;
  uint64_t index_ = 0;
  uint64_t size_ = 0;

 public:
  static bool Sized(uint64_t size) { return size > kPrefix && size <= kMaximum; }

  static bool Candidate(EntryRecord& owner, Digest locator, const Bytes& packet,
                        JournalLink& link) {
    return Parse(owner, locator, packet.data(), packet.size(), link) &&
           link.previous == owner.floor_.entry && Fingerprint(packet, link.digest);
  }

  // Validate the current identity, DACL, canonical header and size before
  // any payload-sized allocation. A caller can demand byte-for-byte equality
  // with the append input as well as the signed digest.
  bool Inspect(EntryRecord& owner, Digest locator, JournalLink& link,
               const Bytes* compare = nullptr) {
    if (!detail::Nonzero(locator) || (path_.empty() && !Root(owner, false)) ||
        !owner.Current() ||
        !Child(Directory(), Name(locator), file_, false, Mode::existing, FILE_GENERIC_READ) ||
        !Identify() || (compare && compare->size() != size_)) return false;
    std::array<BYTE, kPrefix> prefix{};
    if (!ReadExact(file_.value, prefix.data(), static_cast<DWORD>(prefix.size())) ||
        !Parse(owner, locator, prefix.data(), size_, link) ||
        (compare && std::memcmp(compare->data(), prefix.data(), kPrefix))) return false;
    detail::Hash hash;
    hash.Raw(prefix.data(), prefix.size());
    Bytes block(kChunk);
    uint64_t offset = 0;
    while (offset < size_ - kPrefix) {
      const DWORD n = Amount(size_ - kPrefix - offset);
      if (!Progress(owner, offset) || !ReadExact(file_.value, block.data(), n) ||
          (compare && std::memcmp(compare->data() + kPrefix + static_cast<size_t>(offset),
                                  block.data(), n))) return false;
      hash.Raw(block.data(), n);
      offset += n;
    }
    if (!hash.Finish(link.digest) || !detail::Nonzero(link.digest) ||
        !Identify() || !owner.Current()) return false;
    link.physical = index_;
    link.volume = volume_;
    return true;
  }

  // Only after authenticated read authorization may we allocate and return
  // an opaque packet. Rehash the exact output from the still-pinned file.
  bool Copy(EntryRecord& owner, const JournalLink& link, Bytes& output) {
    LARGE_INTEGER zero{};
    if (size_ > output.max_size() || !Identify() ||
        !SetFilePointerEx(file_.value, zero, nullptr, FILE_BEGIN)) return false;
    output.resize(static_cast<size_t>(size_));
    size_t offset = 0;
    while (offset < output.size()) {
      const DWORD n = Amount(output.size() - offset);
      if (!Progress(owner, offset) || !ReadExact(file_.value, output.data() + offset, n))
        return false;
      offset += n;
    }
    Digest digest{};
    return Fingerprint(output, digest) && digest == link.digest;
  }

  bool Finish() {
    if (!Identify() || !file_.Close()) return false;
    while (!path_.empty()) {
      if (!path_.back().Close()) return false;
      path_.pop_back();
    }
    return true;
  }

  bool Append(EntryRecord& owner, Digest locator, const Bytes& packet,
              JournalLink& expected) {
    if (!Root(owner, true) || !owner.Stored(owner.floor_) ||
        !Child(Directory(), Name(locator), file_, false, Mode::create,
               kWriter, &writer_) ||
        !Identify(true) || !reader_.Restrict(file_.value)) return false;
    // Only this original exclusive handle can write. An interrupted creation
    // deliberately leaves the locator occupied, even for an empty file.
    size_t offset = 0;
    while (offset < packet.size()) {
      const DWORD n = Amount(packet.size() - offset);
      DWORD written = 0;
      if (!Progress(owner, offset) ||
          !WriteFile(file_.value, packet.data() + offset, n, &written, nullptr) ||
          written != n) return false;
      offset += n;
    }
    FILE_BASIC_INFO attributes{};
    attributes.FileAttributes = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_ATTRIBUTE_READONLY;
    if (!SetFileInformationByHandle(file_.value, FileBasicInfo, &attributes,
                                    static_cast<DWORD>(sizeof(attributes))) ||
        !FlushFileBuffers(file_.value) || !Identify() || size_ != packet.size() ||
        !file_.Close()) return false;
    JournalLink durable;
    // Retain the immutable handle and path through the signed confirmation.
    if (!Inspect(owner, locator, durable, &packet) ||
        durable.previous != expected.previous || durable.next != expected.next ||
        durable.digest != expected.digest || !durable.physical) return false;
    expected.physical = durable.physical;
    expected.volume = durable.volume;
    return true;
  }

  static bool Same(const JournalLink& a, const JournalLink& b) {
    return a.physical && a.physical == b.physical && a.volume == b.volume &&
           a.previous == b.previous && a.next == b.next && a.digest == b.digest;
  }

  // Recovery walks older parents. The independent issuer authenticates
  // ancestry, not just a smaller revision. Only the exact staged successor
  // may be read ahead of the current signed head, including at genesis.
  static bool Readable(EntryRecord& owner, const JournalLink& row) {
    uint64_t head = 0, revision = 0;
    if (!owner.Revision(owner.floor_.entry, head) || !owner.Revision(row.next, revision))
      return false;
    if (revision < head) return true;
    if (revision == head) return row.next == owner.floor_.entry;
    return owner.staged_ && row.previous == owner.floor_.entry && Same(row, *owner.staged_);
  }

  static Digest Locator(const Bytes& record) {
    Digest result{};
    if (record.size() == kRecord)
      std::copy_n(record.data() + kLocator, result.size(), result.data());
    return result;
  }
};

inline bool EntryRecord::AppendJournal(Digest locator, const Bytes& encrypted) {
  return Run([&] {
    // Own the image before the first reentrant authority call. The issuer
    // verifies the exact pre-reserved proposal, including full ciphertext.
    if (!catalog_until_ || !detail::Nonzero(locator) || !Journal::Sized(encrypted.size()))
      return false;
    const Bytes packet = encrypted;
    JournalLink link;
    if (!Journal::Candidate(*this, locator, packet, link) ||
        !Stored(floor_)) return false;
    uncertain_ = true;
    if (!Authorize(Use::journal_append, floor_, {}, &link) || !Stored(floor_))
      return false;
    Journal journal;
    if (!journal.Append(*this, locator, packet, link) || !Stored(floor_) ||
        !Authorize(Use::journal_read, floor_, {}, &link) || !Stored(floor_) ||
        !journal.Finish()) return false;
    ClearStaged();
    staged_ = std::move(link);
    return true;
  });
}

inline std::optional<Bytes> EntryRecord::ReadJournal(Digest locator) {
  Bytes result;
  const bool valid = Run([&] {
    if (!detail::Nonzero(locator) || !Sample(Use::read)) return false;
    Journal journal;
    JournalLink link;
    if (!journal.Inspect(*this, locator, link) || !Journal::Readable(*this, link))
      return Quarantine();
    if (!Stored(floor_) || !Authorize(Use::journal_read, floor_, {}, &link) ||
        !Stored(floor_)) return Quarantine();
    if (!journal.Copy(*this, link, result) || !Stored(floor_) ||
        !journal.Finish()) return Quarantine();
    return true;
  });
  if (!valid) return std::nullopt;
  return std::optional<Bytes>(std::move(result));
}

// Already inside Advance's Run. Reopen and hold the immutable row through
// the signed transition, local head CAS and independent confirmation. The
// measured authority still decides the vote, permit and sealed projection.
inline bool EntryRecord::PublishJournal(Head next) {
  if (!staged_ || staged_->previous != floor_.entry || staged_->next != next.entry)
    return false;
  Journal journal;
  JournalLink verified;
  if (!journal.Inspect(*this, Journal::Locator(next.entry), verified) ||
      !Journal::Same(verified, *staged_) || !Stored(floor_)) return Quarantine();
  if (!Publish(Slot::entry, std::move(next)) || !Current() || !journal.Finish())
    return Quarantine();
  ClearStaged();
  return true;
}

}  // namespace ultratel::wn
