#pragma once

#include "entry_record.h"

namespace ultratel::wn {

// The signed staging envelope binds the exact catalog revision and release
// pins. The compiled release verifier must separately authenticate the full
// grant, release policy, delivery address and store handoff at dispatch.
class CatalogSeal final {
 public:
  struct Receipt {
    Bytes body;
    uint64_t revision = 0;
    uint64_t from = 0;
    uint64_t until = 0;
    uint64_t trusted_now = 0;
  };

  static std::optional<Receipt> Commit(EntryRecord& owner, const Bytes& body,
                                       Signature signature) {
    return Verify(owner, body, signature, true);
  }

  static std::optional<Receipt> ReadBack(EntryRecord& owner, const Bytes& body,
                                         Signature signature) {
    return Verify(owner, body, signature, false);
  }

 private:
  // RFC 8410 id-Ed25519, absent parameters, pure Ed25519 over the original
  // message. Only accept an OS implementation identifying that algorithm.
  // Systems without support must deny admission. Never substitute ECDH
  // Curve25519, ECDSA, a prehash variant, or digest-only approval.
  static bool Ed25519(Digest public_key, Bytes& message, Signature& signature) {
    char oid[] = "1.3.101.112";
    CERT_PUBLIC_KEY_INFO info{};
    info.Algorithm.pszObjId = oid;
    info.PublicKey.pbData = public_key.data();
    info.PublicKey.cbData = static_cast<DWORD>(public_key.size());
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &info, 0, nullptr, &key)) {
      return false;
    }
    wchar_t name[32]{};
    DWORD length = 0;
    const bool valid =
        BCryptGetProperty(key, BCRYPT_ALGORITHM_NAME, reinterpret_cast<PUCHAR>(name),
                          static_cast<ULONG>(sizeof(name)), &length, 0) == 0 &&
        length == sizeof(L"Ed25519") && name[7] == L'\0' &&
        CompareStringOrdinal(name, 7, L"Ed25519", 7, TRUE) == CSTR_EQUAL &&
        BCryptVerifySignature(key, nullptr, message.data(), static_cast<ULONG>(message.size()),
                              signature.data(), static_cast<ULONG>(signature.size()), 0) == 0;
    BCryptDestroyKey(key);
    return valid;
  }

  static bool Consume(std::string_view& text, std::string_view prefix) {
    if (text.substr(0, prefix.size()) != prefix) return false;
    text.remove_prefix(prefix.size());
    return true;
  }

  // Exactly eight ASCII strings in the staging wire order. Reject escapes,
  // duplicate members, noncanonical decimals and any trailing bytes.
  static bool Parse(const Installation& pins, Receipt& result) {
    std::string_view text(reinterpret_cast<const char*>(result.body.data()),
                          result.body.size());
    return Consume(text, "{\"domain\":\"ultratel.client.v1\",\"environment\":\"staging\","
                         "\"platform\":\"WN\",\"build\":\"") &&
           Consume(text, kBuild) && Consume(text, "\",\"origin\":\"") &&
           Consume(text, pins.origin) && Consume(text, "\",\"revision\":\"") &&
           detail::Decimal(text, result.revision) && Consume(text, "\",\"from\":\"") &&
           detail::Decimal(text, result.from) && Consume(text, "\",\"until\":\"") &&
           detail::Decimal(text, result.until) && text == "\"}" &&
           result.until <= kMaxUtc && result.from < result.until &&
           result.until - result.from <= 86400;
  }

  static Bytes Floor(uint64_t revision, const Digest& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::string value = std::to_string(revision) + ".";
    for (const BYTE b : digest) {
      value.push_back(digits[b >> 4]);
      value.push_back(digits[b & 15]);
    }
    return Bytes(value.begin(), value.end());
  }

  static std::optional<Receipt> Verify(EntryRecord& owner, const Bytes& body,
                                       Signature signature, bool commit) {
    Receipt result;
    const bool valid = owner.Run([&] {
      if (body.empty() || body.size() > 8192) return false;
      result.body = body;
      Digest hash{};
      if (!owner.Current() || !Parse(owner.pins_, result) ||
          !detail::Sha256(result.body.data(), result.body.size(), hash) ||
          hash != owner.pins_.catalog_digest ||
          !Ed25519(owner.pins_.catalog_key, result.body, signature) ||
          !owner.Sample(Use::catalog_read) || owner.clock_ < result.from ||
          owner.clock_ >= result.until) return false;
      uint64_t previous = 0;
      if (!detail::CatalogRevision(owner.floor_.catalog, previous) ||
          result.revision < previous) return owner.Quarantine();
      auto next = owner.floor_;
      next.catalog = Floor(result.revision, hash);
      owner.catalog_until_ = result.until;
      if (result.revision == previous) {
        if (owner.floor_.catalog != next.catalog) return owner.Quarantine();
        if (!owner.Sample(Use::catalog_confirm)) return false;
      } else if (!commit || !owner.Publish(EntryRecord::Slot::catalog, std::move(next))) {
        return false;
      }
      if (!owner.Current()) return false;
      result.trusted_now = owner.clock_;
      return true;
    });
    if (!valid) return std::nullopt;
    return result;
  }
};

}  // namespace ultratel::wn
