#pragma once

#include "device_store.h"

namespace ultratel::wn {

struct Installation {
  Digest installation{};
  uint64_t epoch = 0;
  std::string origin;
  Digest catalog_key{};     // Ed25519 raw public key
  Digest catalog_digest{};  // SHA-256 of the exact pinned catalog body
  Point authority{};        // independent P-256 signed-head authority
  Point device{};           // enrolled TPM P-256 signing public point
};

enum class Use : BYTE {
  open = 1, read, live, advance, transition, confirm, catalog_read,
  catalog_transition, catalog_confirm, proof_open, proof_sign, proof_confirm,
  journal_read, journal_append
};

// The provider recomputes the exact digest from its pre-reserved request,
// the independently pinned device point, this nonce and this UTC second.
struct ProofWitness {
  Digest digest{};
  Digest nonce{};
  uint64_t utc = 0;
};

struct Request {
  Digest owner{};
  Digest challenge{};
  Use use = Use::open;
  // Empty for an independent head fetch. A transition binds its own slot.
  // Journal operations bind the packet's exact parent and next UER images.
  Bytes previous;
  Bytes next;
  ProofWitness proof{};
  Digest journal{};  // SHA-256 of the complete URJ1 image, journal uses only
};

struct SignedHead {
  Bytes entry;
  Bytes catalog;
  bool entry_pristine = false;
  bool catalog_pristine = false;
  bool allowed = false;
  bool revoked = true;
  uint64_t from = 0;
  uint64_t until = 0;
  Signature signature{};  // ECDSA P-256 over PermitDigest, raw 32-byte r || s
};

// Only a compiled, independently authenticated installation provider may
// supply pins and implement this interface. It checks the signed WN release,
// enrolled key and module identity, operating policy, secure UTC, permission,
// foreground session, cancellation and revocation at every point of use.
// Claim grants an exclusive owner across processes. No unsigned local head,
// stale cache, ordinary system clock or automatic provisioning is admissible.
//
// Authorize fetches the independent signed monotonic head. For proof_sign it
// atomically spends the exact typed request reservation (including account,
// body, headers and nonce). Advance verifies the durable immutable row and
// witnesses, spends one transition permit and advances the independent head
// atomically BEFORE returning. For journal_append, require the exact
// independently verified ciphertext, authorized unspent issuer reservation,
// locator, current parent and proposed successor. For journal_read, permit
// only an authenticated ancestor, the current head or this owner's staged
// row. The signed result always names the CURRENT head. Journal access
// cannot spend a publication permit or install a head. Authenticate the
// cipher and its full associated data in the measured journal service.
// Do not reenter this owner from an authority callback. Revoke covers
// partial claims and durably fences uncertainty pending independent
// reconciliation. Never undo a published head.
class Authority {
 public:
  virtual ~Authority() = default;
  virtual bool Claim(const Digest& owner, const Installation& binding) noexcept = 0;
  virtual uint64_t CurrentUtc(const Digest& owner) noexcept = 0;  // zero denies
  virtual bool Authorize(const Request& request, SignedHead& result) noexcept = 0;
  virtual bool Advance(const Request& request, SignedHead& result) noexcept = 0;
  virtual bool Revoke(const Digest& owner, bool uncertain) noexcept = 0;
};

// Canonical local provider contract. Every field is length-prefixed, all
// numbers are unsigned canonical ASCII and the flags are four octets. The
// signed challenge binds this response to one use and one compiled owner.
inline bool PermitDigest(const Installation& pins, const Request& request,
                         const SignedHead& result, Digest& digest) {
  detail::Hash hash;
  hash.Field("app.ultratel.wn.permit.v1");
  hash.Field("staging");
  hash.Field("WN");
  hash.Field(kBuild);
  hash.Field(pins.origin);
  hash.Octets(pins.installation);
  hash.Field(std::to_string(pins.epoch));
  hash.Octets(pins.catalog_key);
  hash.Octets(pins.catalog_digest);
  hash.Octets(pins.authority);
  hash.Octets(pins.device);
  hash.Octets(request.owner);
  hash.Octets(request.challenge);
  hash.Field(std::to_string(static_cast<unsigned>(request.use)));
  hash.Octets(request.previous);
  hash.Octets(request.next);
  hash.Octets(request.proof.digest);
  hash.Octets(request.proof.nonce);
  hash.Field(std::to_string(request.proof.utc));
  // Preserve all pre-existing permit encodings. Never treat a device
  // signature request as an encrypted-row authorization.
  if (request.use == Use::journal_read || request.use == Use::journal_append) {
    if (!detail::Nonzero(request.journal)) return false;
    hash.Field("URJ1");
    hash.Octets(request.journal);
  } else if (detail::Nonzero(request.journal)) {
    return false;
  }
  hash.Octets(result.entry);
  hash.Octets(result.catalog);
  const std::array<BYTE, 4> flags{static_cast<BYTE>(result.entry_pristine),
                                  static_cast<BYTE>(result.catalog_pristine),
                                  static_cast<BYTE>(result.allowed),
                                  static_cast<BYTE>(result.revoked)};
  hash.Octets(flags);
  hash.Field(std::to_string(result.from));
  hash.Field(std::to_string(result.until));
  return hash.Finish(digest);
}

namespace detail {

inline bool Decimal(std::string_view& input, uint64_t& value) {
  if (input.empty() || input.front() < '1' || input.front() > '9') return false;
  value = 0;
  while (!input.empty() && input.front() >= '0' && input.front() <= '9') {
    value = value * 10 + static_cast<unsigned>(input.front() - '0');
    if (value > kMaxCounter) return false;
    input.remove_prefix(1);
  }
  return true;
}

inline bool CatalogRevision(const Bytes& floor, uint64_t& value) {
  value = 0;
  if (floor.empty()) return true;
  if (floor.size() < 66 || floor.size() > 81) return false;
  std::string_view text(reinterpret_cast<const char*>(floor.data()), floor.size());
  if (!Decimal(text, value) || text.size() != 65 || text.front() != '.') return false;
  text.remove_prefix(1);
  return text.find_first_not_of("0123456789abcdef") == std::string_view::npos &&
         text.find_first_not_of('0') != std::string_view::npos;
}

inline bool Origin(std::string_view origin) {
  if (origin.size() > 8192 || origin.substr(0, 8) != "https://") return false;
  origin.remove_prefix(8);
  if (!origin.empty() && origin.back() == '/') origin.remove_suffix(1);
  if (origin.empty() || origin.size() > 253 || origin.back() == '.') return false;
  // Canonical ASCII DNS host. No userinfo, port, path, escaped authority,
  // address literals, fallback normalization or inferred API endpoint.
  for (;;) {
    const auto dot = origin.find('.');
    const auto label = origin.substr(0, dot);
    if (label.empty() || label.size() > 63 || label.front() == '-' ||
        label.back() == '-' || label.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                                                      "0123456789-") !=
                                    std::string_view::npos) return false;
    if (dot == std::string_view::npos) return label.front() >= 'a';
    origin.remove_prefix(dot + 1);
  }
}

}  // namespace detail

class CatalogSeal;
class DeviceProof;

class EntryRecord final : public std::enable_shared_from_this<EntryRecord> {
 public:
  using Anchor = std::array<BYTE, 44>;
  struct Snapshot {
    uint64_t revision = 0;
    Anchor anchor{};
  };

  static std::shared_ptr<EntryRecord> Open(Installation pins,
                                            std::shared_ptr<Authority> authority) {
    {
      Gate lock;
      if (RejectOpening()) return {};
    }
    if (!authority || !detail::Nonzero(pins.installation) || !pins.epoch ||
        pins.epoch > kMaxCounter || !detail::Origin(pins.origin) ||
        !detail::Nonzero(pins.catalog_key) || !detail::Nonzero(pins.catalog_digest) ||
        pins.authority.front() != 4 || pins.device.front() != 4 ||
        pins.authority == pins.device) return {};
    auto self = std::shared_ptr<EntryRecord>(
        new EntryRecord(std::move(pins), std::move(authority)));
    if (!detail::Unlocked() || !detail::Random(self->owner_)) return {};
    const bool opened = self->Run([&] {
      uint64_t revision = 0;
      uint64_t catalog = 0;
      if (!self->authority_->Claim(self->owner_, self->pins_) || !self->Current()) {
        return false;
      }
      if (!DeviceStore::Load(self->floor_) ||
          !self->Revision(self->floor_.entry, revision) ||
          !detail::CatalogRevision(self->floor_.catalog, catalog)) {
        return self->Quarantine();
      }
      return self->Sample(Use::open);
    }, true);
    return opened ? self : nullptr;
  }

  EntryRecord(const EntryRecord&) = delete;
  EntryRecord& operator=(const EntryRecord&) = delete;
  ~EntryRecord() { CloseOnce(); }

  uint64_t Epoch() const { return pins_.epoch; }

  // true + nullopt is exclusively a signed never-provisioned entry.
  bool Read(std::optional<Snapshot>& result) {
    result.reset();
    std::optional<Snapshot> value;
    const bool valid = Run([&] {
      if (!Sample(Use::read)) return false;
      if (floor_.entry.empty()) return true;
      Snapshot snapshot;
      if (!Revision(floor_.entry, snapshot.revision)) return false;
      std::copy_n(floor_.entry.data() + kHeader, snapshot.anchor.size(),
                  snapshot.anchor.data());
      value = snapshot;
      return true;
    });
    if (valid) result = value;
    return valid;
  }

  bool Live() { return Run([&] { return Sample(Use::live); }); }

  // In-process storage primitives on the captured owner. A successful
  // append is provisional. A missing or invalid packet is never genesis.
  bool AppendJournal(Digest locator, const Bytes& encrypted);
  std::optional<Bytes> ReadJournal(Digest locator);

  std::optional<uint64_t> Advance(uint64_t expected, Anchor anchor) {
    const bool valid = Run([&] {
      if (expected >= kMaxCounter || !ValidAnchor(anchor.data(), expected + 1) ||
          !catalog_until_) return false;
      Head next = floor_;
      next.entry = {'U', 'E', 'R', 1};
      auto& bytes = next.entry;
      bytes.insert(bytes.end(), pins_.installation.begin(), pins_.installation.end());
      Append64(bytes, pins_.epoch);
      Append64(bytes, expected + 1);
      bytes.push_back(0);
      bytes.push_back(static_cast<BYTE>(anchor.size()));
      bytes.insert(bytes.end(), anchor.begin(), anchor.end());
      uint64_t revision = 0;
      return Sample(Use::advance) && Revision(floor_.entry, revision) &&
             revision == expected && PublishJournal(std::move(next));
    });
    if (!valid) return std::nullopt;
    return expected + 1;
  }

  void Close() noexcept {
    // Revoke may synchronously disconnect the host and drop its last handle.
    // Retain this object through wiping and process-slot release.
    if (const auto keep_alive = weak_from_this().lock()) keep_alive->CloseOnce();
  }

 private:
  void CloseOnce() noexcept {
    {
      Gate lock;
      if (closed_ || active_ != this) return;
      closed_ = true;
      if (busy_) return;
    }
    Retire();
  }

  friend class CatalogSeal;
  friend class DeviceProof;
  using Head = DeviceStore::Head;
  using Slot = DeviceStore::Slot;
  static constexpr size_t kHeader = 54;
  struct JournalLink {
    // Process-local identity of the physical NTFS record. Never a wire claim.
    uint64_t physical = 0;
    DWORD volume = 0;
    Bytes previous;
    Bytes next;
    Digest digest{};
  };
  class Journal;
  bool PublishJournal(Head next);

  EntryRecord(Installation pins, std::shared_ptr<Authority> authority)
      : pins_(std::move(pins)), authority_(std::move(authority)) {}

  static void Append64(Bytes& bytes, uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
      bytes.push_back(static_cast<BYTE>(value >> shift));
  }

  static uint64_t Read64(const BYTE* data) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value = (value << 8) | data[i];
    return value;
  }

  static bool ValidAnchor(const BYTE* anchor, uint64_t revision) {
    return std::memcmp(anchor, "ULE\1", 4) == 0 && Read64(anchor + 4) == revision &&
           std::any_of(anchor + 12, anchor + 44, [](BYTE b) { return b != 0; });
  }

  bool Revision(const Bytes& frame, uint64_t& revision) const {
    revision = 0;
    if (frame.empty()) return true;
    // UER v1 carrying exactly the Dart ULE v1 locator. No trailing bytes.
    if (frame.size() != kHeader + 44 || std::memcmp(frame.data(), "UER\1", 4) ||
        std::memcmp(frame.data() + 4, pins_.installation.data(), 32) ||
        Read64(frame.data() + 36) != pins_.epoch || frame[52] || frame[53] != 44) {
      return false;
    }
    revision = Read64(frame.data() + 44);
    return revision && revision <= kMaxCounter &&
           ValidAnchor(frame.data() + kHeader, revision);
  }

  struct Gate {
    Gate() { AcquireSRWLockExclusive(&gate_); }
    ~Gate() { ReleaseSRWLockExclusive(&gate_); }
    Gate(const Gate&) = delete;
    Gate& operator=(const Gate&) = delete;
  };

  // Gate held. The active stack owns retirement. A nested attempt to
  // acquire this slot must never let an in-flight issuance escape.
  static bool RejectOpening() {
    if (active_ && active_->busy_) active_->closed_ = true;
    return active_ != nullptr || fenced_;
  }

  bool Held() const {
    Gate lock;
    return active_ == this && busy_ && !closed_;
  }

  bool Quarantine() {
    uncertain_ = true;
    return false;
  }

  bool Current() {
    if (!Held() || !detail::Unlocked()) return false;
    const uint64_t utc = authority_->CurrentUtc(owner_);
    if (utc && utc < clock_) return Quarantine();
    if (!Held() || !utc || utc > kMaxUtc ||
        (lease_until_ && utc >= lease_until_) ||
        (catalog_until_ && utc >= catalog_until_) || !detail::Unlocked()) return false;
    clock_ = utc;
    return true;
  }

  bool Stored(const Head& expected) {
    Head value;
    if (!Current()) return false;
    if (!DeviceStore::Load(value) || !(value == expected)) return Quarantine();
    return Current();
  }

  bool Authorize(Use use, const Head& expected, const ProofWitness& proof = {},
                 const JournalLink* row = nullptr) {
    if ((use == Use::journal_read || use == Use::journal_append) != (row != nullptr))
      return false;
    Request request;
    request.owner = owner_;
    request.use = use;
    request.proof = proof;
    const bool transition = use == Use::transition || use == Use::catalog_transition;
    if (transition) {
      request.previous = use == Use::transition ? floor_.entry : floor_.catalog;
      request.next = use == Use::transition ? expected.entry : expected.catalog;
    } else if (row) {
      request.previous = row->previous;
      request.next = row->next;
      request.journal = row->digest;
    }
    if (!detail::Random(request.challenge) || !Current()) return false;
    SignedHead result;
    if (transition || use == Use::proof_sign) uncertain_ = true;
    const bool received = transition ? authority_->Advance(request, result)
                                     : authority_->Authorize(request, result);
    Digest digest{};
    if (!received || !Current() || !result.allowed || result.revoked) return false;
    if (result.entry != expected.entry || result.catalog != expected.catalog ||
        result.entry_pristine != expected.entry.empty() ||
        result.catalog_pristine != expected.catalog.empty()) return Quarantine();
    if (!result.from || result.from > clock_ || result.until <= clock_ ||
        result.until > kMaxUtc || result.until - result.from > 86400 ||
        (proof.utc && (proof.utc < result.from || proof.utc > clock_))) return false;
    if (!PermitDigest(pins_, request, result, digest) ||
        !detail::VerifyP256(pins_.authority, digest, result.signature)) {
      return Quarantine();
    }
    lease_until_ = result.until;
    return Current();
  }

  bool Sample(Use use, const ProofWitness& proof = {}) {
    return Stored(floor_) && Authorize(use, floor_, proof) && Stored(floor_);
  }

  bool Publish(Slot slot, Head next) {
    const bool entry = slot == Slot::entry;
    if (!Authorize(entry ? Use::transition : Use::catalog_transition, next) ||
        !DeviceStore::Swap(slot, floor_, next, [&] { return Current(); }) ||
        !Stored(next) || !Authorize(entry ? Use::confirm : Use::catalog_confirm, next) ||
        !Stored(next)) return false;
    floor_ = std::move(next);
    return true;
  }

  // No external code under the process gate. Reentrancy cancels the owner
  // while the outer frame retains its slot until revocation has completed.
  template <typename Work>
  bool Run(Work work, bool opening = false) {
    // Revoke may reenter from the destructor with no remaining owner.
    // Never throw bad_weak_ptr across a noexcept provider callback.
    const auto keep_alive = weak_from_this().lock();
    if (!keep_alive) return false;
    {
      Gate lock;
      if (opening) {
        if (RejectOpening()) return false;
        active_ = this;
      }
      if (active_ != this || closed_) return false;
      if (busy_) {
        closed_ = true;
        return false;
      }
      busy_ = true;
    }
    bool succeeded = false;
#if defined(_CPPUNWIND) || defined(__EXCEPTIONS)
    try {
      succeeded = work();
    } catch (...) {
      // A thrown local operation may have crossed a durable boundary.
      // Preserve uncertain_ and release only through normal retirement.
      succeeded = false;
    }
#else
    succeeded = work();
#endif
    {
      Gate lock;
      busy_ = false;
      if (succeeded && active_ == this && !closed_) {
        uncertain_ = false;
        return true;
      }
      closed_ = true;
    }
    Retire();
    return false;
  }

  void ClearStaged() noexcept {
    if (!staged_) return;
    for (auto* frame : {&staged_->previous, &staged_->next}) {
      if (!frame->empty()) SecureZeroMemory(frame->data(), frame->size());
    }
    SecureZeroMemory(staged_->digest.data(), staged_->digest.size());
    staged_.reset();
  }

  void Retire() noexcept {
    const bool released = authority_->Revoke(owner_, uncertain_);
    ClearStaged();
    SecureZeroMemory(owner_.data(), owner_.size());
    if (!floor_.entry.empty()) SecureZeroMemory(floor_.entry.data(), floor_.entry.size());
    Gate lock;
    if (!released || active_ != this || uncertain_) fenced_ = true;
    if (active_ == this) active_ = nullptr;
  }

  inline static SRWLOCK gate_ = SRWLOCK_INIT;
  inline static EntryRecord* active_ = nullptr;
  inline static bool fenced_ = false;

  const Installation pins_;
  const std::shared_ptr<Authority> authority_;
  Digest owner_{};
  Head floor_;
  std::optional<JournalLink> staged_;
  uint64_t clock_ = 0;
  uint64_t lease_until_ = 0;
  uint64_t catalog_until_ = 0;
  bool busy_ = false;
  bool closed_ = false;
  bool uncertain_ = false;
};

}  // namespace ultratel::wn

#include "entry_journal.h"
