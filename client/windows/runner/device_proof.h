#pragma once

#include "entry_record.h"

namespace ultratel::wn {

class DeviceProof final {
 public:
  enum class Family { entry, session };
  struct Input {
    Family family;
    std::string_view operation;
    std::string_view method;
    std::string_view uri;
    std::string_view idempotency_key;
    std::string_view body;
    std::optional<std::string_view> bearer;
    std::optional<std::string_view> flow;
    std::optional<std::string_view> receipt;
    bool has_flow_id = false;
  };

  // Borrowed strings must be stable through preparation. The compiled
  // authority independently checks its sealed exact request reservation.
  // The caller rechecks the bound lease at dispatch and never logs proofs.
  static std::optional<std::string> Sign(EntryRecord& owner, const Input& input) {
    std::string output;
    const bool valid = owner.Run([&] {
      Prepared fields;
      ProofWitness witness;
      Digest kid{};
      if (!owner.catalog_until_ || !Prepare(input, owner.pins_.origin, fields) ||
          !owner.Sample(Use::proof_open) || !detail::Random(witness.nonce) ||
          !detail::Sha256(owner.pins_.device.data(), owner.pins_.device.size(), kid)) {
        return false;
      }
      witness.utc = owner.clock_;
      const std::string seconds = std::to_string(witness.utc);
      detail::Hash hash;
      hash.Raw("UTDEVICE1", 9);
      hash.Field("staging");
      hash.Field(fields.family);
      hash.Field(fields.operation);
      hash.Field(fields.method);
      hash.Field(fields.uri);
      hash.Field(fields.key);
      hash.Octets(kid);
      hash.Octets(witness.nonce);
      hash.Field(seconds);
      for (const auto& digest : fields.digests) hash.Octets(digest);
      if (!hash.Finish(witness.digest) || !owner.Current()) return false;
      EnrolledKey key;
      Signature signature{};
      if (!key.Open(owner.pins_.device) || !owner.Sample(Use::proof_sign, witness) ||
          !owner.Current() || !key.Sign(witness.digest, signature) || !owner.Current() ||
          !detail::VerifyP256(owner.pins_.device, witness.digest, signature) ||
          !owner.Sample(Use::proof_confirm, witness)) return false;
      Bytes der;
      if (!Der(signature, der)) return false;
      output = "utd1.";
      if (!Encode(kid, output)) return false;
      output.push_back('.');
      if (!Encode(witness.nonce, output)) return false;
      output += "." + seconds + ".";
      return Encode(der, output) && owner.Current();
    });
    if (!valid) {
      if (!output.empty()) SecureZeroMemory(output.data(), output.size());
      return std::nullopt;
    }
    return output;
  }

 private:
  class EnrolledKey final {
   public:
    EnrolledKey() = default;
    EnrolledKey(const EnrolledKey&) = delete;
    EnrolledKey& operator=(const EnrolledKey&) = delete;
    ~EnrolledKey() {
      if (key_) NCryptFreeObject(key_);
      if (provider_) NCryptFreeObject(provider_);
    }

    bool Open(const Point& expected) {
      constexpr wchar_t alias[] = L"app.ultratel.proof.v1";
      DWORD implementation = 0;
      DWORD type = 0;
      DWORD usage = 0;
      DWORD bits = 0;
      DWORD policy = 0;
      if (NCryptOpenStorageProvider(&provider_, MS_PLATFORM_CRYPTO_PROVIDER, 0) !=
              ERROR_SUCCESS ||
          !Property(provider_, NCRYPT_IMPL_TYPE_PROPERTY, implementation) ||
          !(implementation & NCRYPT_IMPL_HARDWARE_FLAG) ||
          (implementation & NCRYPT_IMPL_SOFTWARE_FLAG) ||
          NCryptOpenKey(provider_, &key_, alias, 0, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS ||
          !TextProperty(NCRYPT_NAME_PROPERTY, alias) ||
          !TextProperty(NCRYPT_ALGORITHM_PROPERTY, NCRYPT_ECDSA_P256_ALGORITHM) ||
          !Property(key_, NCRYPT_KEY_TYPE_PROPERTY, type) || type != 0 ||
          !Property(key_, NCRYPT_EXPORT_POLICY_PROPERTY, policy) || policy != 0 ||
          !Property(key_, NCRYPT_KEY_USAGE_PROPERTY, usage) ||
          usage != NCRYPT_ALLOW_SIGNING_FLAG ||
          !Property(key_, NCRYPT_LENGTH_PROPERTY, bits) || bits != 256) return false;

      // Only the public coordinates may leave the Platform Crypto Provider.
      BCRYPT_ECCKEY_BLOB header{};
      std::array<BYTE, sizeof(header) + 64> blob{};
      DWORD size = 0;
      if (NCryptExportKey(key_, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(),
                          static_cast<DWORD>(blob.size()), &size, NCRYPT_SILENT_FLAG) !=
              ERROR_SUCCESS || size != blob.size()) return false;
      std::memcpy(&header, blob.data(), sizeof(header));
      return header.dwMagic == BCRYPT_ECDSA_PUBLIC_P256_MAGIC && header.cbKey == 32 &&
             expected[0] == 4 &&
             std::memcmp(blob.data() + sizeof(header), expected.data() + 1, 64) == 0;
    }

    bool Sign(Digest digest, Signature& signature) const {
      DWORD size = 0;
      return NCryptSignHash(key_, nullptr, digest.data(), static_cast<DWORD>(digest.size()),
                            signature.data(), static_cast<DWORD>(signature.size()), &size,
                            NCRYPT_SILENT_FLAG) == ERROR_SUCCESS &&
             size == signature.size();
    }

   private:
    static bool Property(NCRYPT_HANDLE handle, LPCWSTR property, DWORD& value) {
      DWORD size = 0;
      return NCryptGetProperty(handle, property, reinterpret_cast<PBYTE>(&value),
                               static_cast<DWORD>(sizeof(value)), &size,
                               NCRYPT_SILENT_FLAG) == ERROR_SUCCESS &&
             size == sizeof(value);
    }

    template <size_t N>
    bool TextProperty(LPCWSTR property, const wchar_t (&expected)[N]) const {
      wchar_t value[N]{};
      DWORD size = 0;
      return NCryptGetProperty(key_, property, reinterpret_cast<PBYTE>(value),
                               static_cast<DWORD>(sizeof(value)), &size,
                               NCRYPT_SILENT_FLAG) == ERROR_SUCCESS &&
             size == sizeof(value) && !std::memcmp(value, expected, sizeof(value));
    }

    NCRYPT_PROV_HANDLE provider_ = 0;
    NCRYPT_KEY_HANDLE key_ = 0;
  };

  struct Prepared {
    std::string family, operation, method, uri, key;
    std::array<Digest, 4> digests{};
    ~Prepared() {
      SecureZeroMemory(digests.data(), sizeof(digests));
      if (!key.empty()) SecureZeroMemory(key.data(), key.size());
      if (!uri.empty()) SecureZeroMemory(uri.data(), uri.size());
    }
  };

  static bool Header(std::string_view value, size_t limit) {
    return !value.empty() && value.size() <= limit &&
           std::all_of(value.begin(), value.end(), [](char c) {
             return c >= '!' && c <= '~' && c != ',';
           });
  }

  static bool Target(std::string_view value, std::string_view origin,
                     std::string_view& path) {
    if (value.size() > 8192 || origin.empty()) return false;
    if (origin.back() == '/') origin.remove_suffix(1);
    if (value.substr(0, origin.size()) != origin) return false;
    path = value.substr(origin.size());
    if (path.substr(0, 4) != "/v1/" || path.size() == 4) return false;
    const auto query = path.find('?');
    const auto resource = path.substr(0, query);
    if (resource.find("//") != std::string_view::npos ||
        resource.find("/./") != std::string_view::npos ||
        resource.find("/../") != std::string_view::npos ||
        resource.substr(resource.size() - 2) == "/." ||
        resource.substr(resource.size() - 3) == "/..") return false;
    constexpr std::string_view hex = "0123456789ABCDEF";
    constexpr std::string_view allowed =
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
        "-._~!$&'()*+,;=:@/?%";
    for (size_t i = 0; i < path.size(); ++i) {
      const char c = path[i];
      if (allowed.find(c) == std::string_view::npos) return false;
      if (c != '%') continue;
      if (i + 2 >= path.size()) return false;
      const auto hi = hex.find(path[i + 1]);
      const auto lo = hex.find(path[i + 2]);
      if (hi == std::string_view::npos || lo == std::string_view::npos) return false;
      const auto decoded = hi * 16 + lo;
      if (decoded < 32 || decoded == 127 ||
          (i < query && (decoded == '.' || decoded == '/' ||
                         decoded == '\\' || decoded == '%'))) return false;
      i += 2;
    }
    return true;
  }

  static bool Route(const Input& input, std::string_view path) {
    const unsigned credentials = (input.bearer ? 1u : 0u) |
                                 (input.flow ? 2u : 0u) | (input.receipt ? 4u : 0u);
    if (input.family == Family::session) {
      return input.operation.empty() && credentials == 1 && !input.has_flow_id &&
             (input.method == "GET" || input.method == "POST" || input.method == "PATCH" ||
              input.method == "PUT" || input.method == "DELETE");
    }
    if (input.family != Family::entry || input.idempotency_key.empty() ||
        input.body.empty() ||
        input.method != (input.operation == "changeIdentity" ? "PATCH" : "POST")) {
      return false;
    }
    struct Entry {
      std::string_view operation;
      std::string_view path;
      unsigned credentials;
    };
    const Entry routes[] = {
        {"startAuth", "/v1/auth/start", 0},
        {"sendOTP", "/v1/auth/otp/send", 2},
        {"checkOTP", "/v1/auth/otp/check", 2},
        {"register", "/v1/auth/register", 2},
        {"createQR", "/v1/auth/qr", 0},
        {"approveQR", "/v1/auth/qr/approve", 1},
        {"claimQR", "/v1/auth/qr/claim", 0},
        {"cancelAuth", "/v1/auth/cancel", 2},
        {"unlock", "/v1/access/unlock", input.has_flow_id ? 2u : 1u},
        {"restart", "/v1/account/restarts", 4},
        {"beginEdit", "/v1/profile/edits", 1},
        {"changeIdentity", "/v1/profile", 3},
        {"refreshLocked", "/v1/access/control", 1},
        {"restartAccount", "/v1/account/restarts/commit", 4},
    };
    if (input.operation == "changeIdentity" && !input.has_flow_id) return false;
    for (const auto& route : routes) {
      if (route.operation == input.operation)
        return path == route.path && credentials == route.credentials;
    }
    return false;
  }

  static bool Prepare(const Input& input, std::string_view origin, Prepared& result) {
    std::string_view path;
    if (input.operation.size() > 64 || input.body.size() > 4 * 1024 * 1024 ||
        (!input.idempotency_key.empty() && !Header(input.idempotency_key, 256)) ||
        (input.bearer && !Header(*input.bearer, 8192)) ||
        (input.flow && !Header(*input.flow, 8192)) ||
        (input.receipt && !Header(*input.receipt, 8192)) ||
        !Target(input.uri, origin, path) || !Route(input, path)) return false;
    if (!input.body.empty() &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.body.data(),
                            static_cast<int>(input.body.size()), nullptr, 0) <= 0) {
      return false;
    }
    result.family = input.family == Family::entry ? "entry" : "session";
    result.operation = input.operation;
    result.method = input.method;
    result.uri = input.uri;
    result.key = input.idempotency_key;
    const std::array<std::string_view, 4> fields{
        input.body, input.bearer.value_or(""), input.flow.value_or(""),
        input.receipt.value_or("")};
    for (size_t i = 0; i < fields.size(); ++i) {
      if (!detail::Sha256(fields[i].data(), fields[i].size(), result.digests[i])) {
        return false;
      }
    }
    return true;
  }

  // CNG returns fixed-width big-endian r||s. The wire uses two minimal
  // positive ASN.1 INTEGERs in a short-form DER SEQUENCE.
  static bool Der(const Signature& raw, Bytes& out) {
    out = {0x30, 0};
    for (size_t start = 0; start < raw.size(); start += 32) {
      const size_t end = start + 32;
      size_t first = start;
      while (first < end && raw[first] == 0) ++first;
      if (first == end) return false;
      const bool pad = (raw[first] & 0x80) != 0;
      out.push_back(2);
      out.push_back(static_cast<BYTE>(end - first + (pad ? 1u : 0u)));
      if (pad) out.push_back(0);
      out.insert(out.end(), raw.data() + first, raw.data() + end);
    }
    out[1] = static_cast<BYTE>(out.size() - 2);
    return out.size() >= 8 && out.size() <= 72;
  }

  template <typename Range>
  static bool Encode(const Range& data, std::string& output) {
    char text[128]{};
    DWORD length = static_cast<DWORD>(sizeof(text));
    if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, text, &length)) {
      return false;
    }
    const size_t count = 4 * ((data.size() + 2) / 3);
    if (count >= sizeof(text) || text[count] != '\0') return false;
    for (size_t i = 0; i < count; ++i) {
      if (text[i] == '=') break;
      output.push_back(text[i] == '+' ? '-' : text[i] == '/' ? '_' : text[i]);
    }
    return true;
  }
};

}  // namespace ultratel::wn
