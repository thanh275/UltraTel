#pragma once

// Compiled, in-process Windows staging adapter. No static initialization
// touches a profile, provider, key, window or Flutter messenger.
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <ktmw32.h>
#include <ncrypt.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ktmw32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "wtsapi32.lib")

namespace ultratel::wn {

using Bytes = std::vector<BYTE>;
using Digest = std::array<BYTE, 32>;
using Point = std::array<BYTE, 65>;
using Signature = std::array<BYTE, 64>;
inline constexpr uint64_t kMaxCounter = 9007199254740991ULL;
inline constexpr uint64_t kMaxUtc = 253402300799ULL;
inline constexpr char kBuild[] = "0.5.0+5";

namespace detail {

template <typename Range>
bool Nonzero(const Range& bytes) {
  return std::any_of(bytes.begin(), bytes.end(), [](BYTE b) { return b != 0; });
}

inline bool Random(Digest& value) {
  return BCryptGenRandom(nullptr, value.data(), static_cast<ULONG>(value.size()),
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 && Nonzero(value);
}

// Streaming CNG SHA-256. Field() is an unsigned 32-bit big-endian length
// followed by exactly that many octets. No concatenated credentials buffer.
class Hash final {
 public:
  Hash() {
    valid_ = BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM,
                                         MS_PRIMITIVE_PROVIDER, 0) == 0 &&
             BCryptCreateHash(algorithm_, &hash_, nullptr, 0, nullptr, 0, 0) == 0;
  }
  Hash(const Hash&) = delete;
  Hash& operator=(const Hash&) = delete;
  ~Hash() {
    if (hash_) BCryptDestroyHash(hash_);
    if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
  }

  void Raw(const void* data, size_t count) {
    if (count == 0) return;
    valid_ = valid_ && data && count <= UINT32_MAX &&
             BCryptHashData(hash_, static_cast<PUCHAR>(const_cast<void*>(data)),
                            static_cast<ULONG>(count), 0) == 0;
  }
  void Length(size_t count) {
    if (count > UINT32_MAX) valid_ = false;
    const BYTE size[] = {static_cast<BYTE>(count >> 24), static_cast<BYTE>(count >> 16),
                         static_cast<BYTE>(count >> 8), static_cast<BYTE>(count)};
    Raw(size, sizeof(size));
  }
  void Field(std::string_view text) {
    Length(text.size());
    Raw(text.data(), text.size());
  }
  template <typename Range>
  void Octets(const Range& bytes) {
    Length(bytes.size());
    Raw(bytes.data(), bytes.size());
  }
  bool Finish(Digest& value) {
    if (!valid_) return false;
    valid_ = false;
    return BCryptFinishHash(hash_, value.data(), static_cast<ULONG>(value.size()), 0) == 0;
  }

 private:
  BCRYPT_ALG_HANDLE algorithm_ = nullptr;
  BCRYPT_HASH_HANDLE hash_ = nullptr;
  bool valid_ = false;
};

inline bool Sha256(const void* data, size_t length, Digest& value) {
  Hash hash;
  hash.Raw(data, length);
  return hash.Finish(value);
}

inline bool VerifyP256(const Point& point, Digest digest, Signature signature) {
  if (point[0] != 4) return false;
  const BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32};
  std::array<BYTE, sizeof(header) + 64> blob{};
  std::memcpy(blob.data(), &header, sizeof(header));
  std::memcpy(blob.data() + sizeof(header), point.data() + 1, 64);
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
  const bool valid =
      BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM,
                                  MS_PRIMITIVE_PROVIDER, 0) == 0 &&
      BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob.data(),
                          static_cast<ULONG>(blob.size()), 0) == 0 &&
      BCryptVerifySignature(key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                            signature.data(), static_cast<ULONG>(signature.size()), 0) == 0;
  if (key) BCryptDestroyKey(key);
  if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
  return valid;
}

inline bool Unlocked() {
  HANDLE thread = nullptr;
  if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread)) {
    CloseHandle(thread);
    return false;
  }
  if (GetLastError() != ERROR_NO_TOKEN) return false;
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !session) return false;
  LPWSTR buffer = nullptr;
  DWORD size = 0;
  if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session,
                                   WTSSessionInfoEx, &buffer, &size)) return false;
  const auto* info = reinterpret_cast<const WTSINFOEXW*>(buffer);
  const bool active = info && size >= sizeof(WTSINFOEXW) && info->Level == 1 &&
                      info->Data.WTSInfoExLevel1.SessionId == session &&
                      info->Data.WTSInfoExLevel1.SessionState == WTSActive &&
                      info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
  WTSFreeMemory(buffer);
  return active;
}

}  // namespace detail

class EntryRecord;

// Two fixed values in the current user's local registry hive. No general
// storage API, filesystem paths, credential slots, delete or reset operation.
class DeviceStore final {
  friend class EntryRecord;
  enum class Slot { entry, catalog };
  static constexpr wchar_t kKey[] = L"UltraTel.Device.WN.v1";
  static constexpr DWORD kLimit = 8192;
  static constexpr DWORD kCipherLimit = 16384;

  struct Key {
    HKEY handle = nullptr;
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() { if (handle) RegCloseKey(handle); }
  };

  struct ProtectedData {
    DATA_BLOB blob{};
    ProtectedData() = default;
    ProtectedData(const ProtectedData&) = delete;
    ProtectedData& operator=(const ProtectedData&) = delete;
    ~ProtectedData() {
      if (blob.pbData) {
        SecureZeroMemory(blob.pbData, blob.cbData);
        LocalFree(blob.pbData);
      }
    }
  };

  // Open the two path components separately with OPEN_LINK. Never follow
  // a registry symlink or accept an inherited, null or widened store DACL.
  class Profile final {
   public:
    bool Open() {
      if (!detail::Unlocked()) return false;
      HANDLE token = nullptr;
      if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
      DWORD size = 0;
      const BOOL ok = GetTokenInformation(token, TokenUser, user_,
                                          static_cast<DWORD>(sizeof(user_)), &size);
      CloseHandle(token);
      if (!ok || size < sizeof(TOKEN_USER)) return false;
      sid_ = reinterpret_cast<TOKEN_USER*>(user_)->User.Sid;
      LPWSTR name = nullptr;
      if (!IsValidSid(sid_) || !ConvertSidToStringSidW(sid_, &name)) return false;
      const LSTATUS result =
          RegOpenKeyExW(HKEY_USERS, name, REG_OPTION_OPEN_LINK,
                        KEY_QUERY_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
                        &hive_.handle);
      LocalFree(name);
      return result == ERROR_SUCCESS && NoLink(hive_.handle);
    }

    bool Access(Key& key, HANDLE transaction = nullptr) {
      constexpr REGSAM read = KEY_QUERY_VALUE | READ_CONTROL | KEY_WOW64_64KEY;
      const LSTATUS result = transaction
          ? RegOpenKeyTransactedW(hive_.handle, kKey, REG_OPTION_OPEN_LINK,
                                  read | KEY_SET_VALUE, &key.handle, transaction, nullptr)
          : RegOpenKeyExW(hive_.handle, kKey, REG_OPTION_OPEN_LINK, read, &key.handle);
      if (result == ERROR_FILE_NOT_FOUND) {
        if (!transaction) return true;  // absence still needs signed genesis
        // Creation may race an existing link. Reopen the literal registry
        // name inside the same transaction and inspect it before any writes.
        Key created;
        if (!Create(created, transaction) ||
            RegOpenKeyTransactedW(hive_.handle, kKey, REG_OPTION_OPEN_LINK,
                                  read | KEY_SET_VALUE, &key.handle, transaction,
                                  nullptr) != ERROR_SUCCESS) return false;
      } else if (result != ERROR_SUCCESS) {
        return false;
      }
      return Check(key.handle);
    }

    bool Check(HKEY key) const {
      if (!key || !NoLink(key)) return false;
      PSID owner = nullptr;
      PACL acl = nullptr;
      PSECURITY_DESCRIPTOR descriptor = nullptr;
      if (GetSecurityInfo(key, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION |
                          DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr,
                          &descriptor) != ERROR_SUCCESS) return false;
      SECURITY_DESCRIPTOR_CONTROL control{};
      DWORD revision = 0;
      void* raw = nullptr;
      bool valid = descriptor && owner && IsValidSid(owner) && EqualSid(owner, sid_) &&
                   GetSecurityDescriptorControl(descriptor, &control, &revision) &&
                   (control & SE_DACL_PROTECTED) && (control & SE_DACL_PRESENT) &&
                   acl && IsValidAcl(acl) && acl->AceCount == 1 && GetAce(acl, 0, &raw);
      if (valid) {
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        valid = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                ace->Header.AceFlags == 0 &&
                ace->Header.AceSize == offsetof(ACCESS_ALLOWED_ACE, SidStart) +
                                           GetLengthSid(sid_) &&
                ace->Mask == KEY_ALL_ACCESS && IsValidSid(&ace->SidStart) &&
                EqualSid(&ace->SidStart, sid_);
      }
      LocalFree(descriptor);
      return valid;
    }

   private:
    static bool NoLink(HKEY key) {
      DWORD type = 0;
      return RegQueryValueExW(key, L"SymbolicLinkValue", nullptr, &type, nullptr,
                              nullptr) == ERROR_FILE_NOT_FOUND;
    }

    bool Create(Key& key, HANDLE transaction) const {
      alignas(ACL) BYTE bytes[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) +
                              SECURITY_MAX_SID_SIZE]{};
      auto* acl = reinterpret_cast<ACL*>(bytes);
      SECURITY_DESCRIPTOR descriptor{};
      if (!InitializeAcl(acl, static_cast<DWORD>(sizeof(bytes)), ACL_REVISION) ||
          !AddAccessAllowedAce(acl, ACL_REVISION, KEY_ALL_ACCESS, sid_) ||
          !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
          !SetSecurityDescriptorOwner(&descriptor, sid_, FALSE) ||
          !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
          !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED,
                                        SE_DACL_PROTECTED)) return false;
      SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), &descriptor, FALSE};
      DWORD disposition = 0;
      return RegCreateKeyTransactedW(hive_.handle, kKey, 0, nullptr,
                                     REG_OPTION_NON_VOLATILE,
                                     KEY_QUERY_VALUE | KEY_SET_VALUE | READ_CONTROL |
                                         KEY_WOW64_64KEY,
                                     &security, &key.handle, &disposition, transaction,
                                     nullptr) == ERROR_SUCCESS &&
             disposition == REG_CREATED_NEW_KEY;
    }

    alignas(TOKEN_USER) BYTE user_[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    PSID sid_ = nullptr;
    Key hive_;
  };

  static const wchar_t* Name(Slot slot) {
    return slot == Slot::entry ? L"entry" : L"catalog";
  }

  static DATA_BLOB Context(Slot slot) {
    // Non-secret DPAPI context separates the two fixed purposes.
    static BYTE entry[] = "app.ultratel.WN.entry.v1";
    static BYTE catalog[] = "app.ultratel.WN.catalog.v1";
    return slot == Slot::entry ? DATA_BLOB{sizeof(entry), entry}
                               : DATA_BLOB{sizeof(catalog), catalog};
  }

  static bool Read(HKEY key, Slot slot, Bytes& value) {
    value.clear();
    if (!key) return true;
    std::array<BYTE, kCipherLimit> ciphertext{};
    DWORD type = 0;
    DWORD size = static_cast<DWORD>(ciphertext.size());
    const LSTATUS result = RegQueryValueExW(key, Name(slot), nullptr, &type,
                                            ciphertext.data(), &size);
    if (result == ERROR_FILE_NOT_FOUND) return true;
    if (result != ERROR_SUCCESS || type != REG_BINARY || !size ||
        size > ciphertext.size()) return false;
    DATA_BLOB input{size, ciphertext.data()};
    DATA_BLOB context = Context(slot);
    ProtectedData output;
    if (!CryptUnprotectData(&input, nullptr, &context, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output.blob) ||
        !output.blob.pbData || !output.blob.cbData || output.blob.cbData > kLimit) {
      return false;
    }
    value.assign(output.blob.pbData, output.blob.pbData + output.blob.cbData);
    return true;
  }

  struct Head {
    Bytes entry;
    Bytes catalog;
    bool operator==(const Head& other) const {
      return entry == other.entry && catalog == other.catalog;
    }
  };

  static bool ReadHead(HKEY key, Head& head) {
    return Read(key, Slot::entry, head.entry) && Read(key, Slot::catalog, head.catalog);
  }

  static bool Load(Head& head) {
    Profile profile;
    Key key;
    return profile.Open() && profile.Access(key) && ReadHead(key.handle, head) &&
           (!key.handle || profile.Check(key.handle));
  }

  struct Transaction {
    HANDLE handle = CreateTransaction(nullptr, nullptr, 0, 0, 0, 0, nullptr);
    bool committed = false;
    Transaction() = default;
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    ~Transaction() {
      if (handle && handle != INVALID_HANDLE_VALUE) {
        if (!committed) RollbackTransaction(handle);
        CloseHandle(handle);
      }
    }
  };

  template <typename Current>
  static bool Swap(Slot slot, const Head& expected, const Head& next, Current current) {
    const auto& value = slot == Slot::entry ? next.entry : next.catalog;
    if (value.empty() || value.size() > kLimit || expected == next ||
        (slot == Slot::entry ? expected.catalog != next.catalog
                             : expected.entry != next.entry)) return false;
    DATA_BLOB input{static_cast<DWORD>(value.size()), const_cast<BYTE*>(value.data())};
    DATA_BLOB context = Context(slot);
    ProtectedData output;
    Profile profile;
    if (!current() || !profile.Open() ||
        !CryptProtectData(&input, nullptr, &context, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output.blob) ||
        !output.blob.pbData || !output.blob.cbData ||
        output.blob.cbData > kCipherLimit) return false;

    // All writers modify one common value FIRST. TxR holds this write
    // through commit across threads, processes and logon sessions. Conflicts
    // and unsupported transactions fail closed. Never retry a spent permit.
    Transaction transaction;
    Key key;
    Digest writer{};
    Head observed;
    if (!transaction.handle || transaction.handle == INVALID_HANDLE_VALUE ||
        !profile.Access(key, transaction.handle) || !detail::Random(writer) ||
        RegSetValueExW(key.handle, L"writer", 0, REG_BINARY, writer.data(),
                       static_cast<DWORD>(writer.size())) != ERROR_SUCCESS ||
        !ReadHead(key.handle, observed) || !(observed == expected) || !current() ||
        RegSetValueExW(key.handle, Name(slot), 0, REG_BINARY, output.blob.pbData,
                       output.blob.cbData) != ERROR_SUCCESS ||
        !ReadHead(key.handle, observed) || !(observed == next) ||
        !profile.Check(key.handle) || !current() || !CommitTransaction(transaction.handle)) {
      return false;
    }
    transaction.committed = true;
    Key durable;
    return profile.Access(durable) && durable.handle &&
           RegFlushKey(durable.handle) == ERROR_SUCCESS &&
           ReadHead(durable.handle, observed) && observed == next &&
           profile.Check(durable.handle) && current();
  }
};

}  // namespace ultratel::wn
