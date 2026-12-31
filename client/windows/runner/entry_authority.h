#pragma once

#include "entry_record.h"

#include <atomic>
#include <chrono>
#include <functional>

namespace ultratel::wn {

// Supplied by the measured embedder independently of the exchange. Image
// covers the WN release, catalog and modules. signer is SHA-256 of the
// pinned Authenticode signing certificate. No caller-selected trust root.
struct JournalPins {
  Installation binding;
  Digest image{};
  Digest signer{};
};

struct JournalReply {
  uint64_t serial = 0;
  uint64_t utc_micros = 0;
  uint64_t until_micros = 0;
  SignedHead head;  // Non-native calls use only entry and entry_pristine.
  Signature signature{};
};

// Same resident.v1 framing as AN/TA. All integers unsigned big-endian.
// F = u16 length + bytes, text ASCII. Requests are the concatenation of
// F("app.ultratel.resident.v1"), F("staging"), F("WN"), F("0.5.0+5"),
// F(origin), installation[32], epoch:u64, image[32], signer[32], device[65],
// SHA256(issuer X.509 SPKI)[32], owner[32], challenge[32], F(operation),
// F(previous UER), F(next UER), F(SHA256(URJ1)), F(decision commitment).
// Missing fields are empty. Every nonterminal probe during a
// proposal includes the pending UER pair and any already cast vote.
// Historical row operations independently name their own UER pair.
// Reply body = serial:u64, UTC:u64, exclusive expiry:u64 (times in us),
// 1 for certified pristine or 2 + current UER[98]. When Request is present,
// append PermitDigest(binding, Request, head)[32] to this body. In that
// case also sign PermitDigest itself per entry_record.h, sharing the fresh
// challenge. WN uses CNG P-256 r||s[64] instead of DER for both signatures.
// The resident signature covers SHA256(request || reply body).
//
// One synchronous exchange, signed successes only. A default reply denies.
// CLAIM acquires cross-process ownership. Every use rechecks installed image,
// signer, TPM enrollment, policy, session, permission and cancellation. Bound
// expiry by ALL applicable grants. Sign secure UTC and increasing serials
// over the independently durable current head. Verify exact pre-reserved
// ciphertext and all 205 AAD bytes by URJ1 digest, including ancestry on
// READ_ROW. HOLD locks one staged row, inputs and head through RELEASE.
// Verify the canonical decision before spending the permit and advancing
// atomically on TRANSITION. REFUSE and WITHDRAW consume without advance.
// ACK_* certifies durable disposition. CLOSE/FENCE drain even partial claims.
// FENCE prevents readmission until reconciliation. Preserve the independent
// catalog and proof reservations required by Authority. Never retry a call.
using JournalSupervisor =
    std::function<JournalReply(Bytes, std::optional<Request>)>;

// Verified evidence for the measured caller. Never an input to admission.
struct JournalReceipt {
  Bytes request;
  Bytes response;  // Signed body followed by the resident signature.
  uint64_t utc_micros = 0;
  Bytes entry;
};

namespace detail {

template <class Work>
bool CheckedJournalCall(Work&& work) noexcept {
#if defined(_CPPUNWIND) || defined(__EXCEPTIONS)
  try {
    return work();
  } catch (...) {
    return false;
  }
#else
  return work();
#endif
}

}  // namespace detail

class JournalOwner;

class EntryAuthority final : public Authority {
  friend class JournalOwner;

  enum class State { empty, staged, held, voted, ready, swapped, published, refused, confirmed };
  struct Row {
    Bytes previous;
    Bytes next;
    Digest digest{};
  };

  EntryAuthority(JournalPins pins, JournalSupervisor exchange)
      : pins_(std::move(pins)), exchange_(std::move(exchange)) {}

  template <class Range>
  static void Raw(Bytes& out, const Range& data) {
    if (data.empty()) return;
    const auto* begin = reinterpret_cast<const BYTE*>(data.data());
    out.insert(out.end(), begin, begin + data.size());
  }

  template <class Range>
  static void Field(Bytes& out, const Range& data) {
    // All callers use fixed-size fields or the validated ASCII origin.
    out.push_back(static_cast<BYTE>(data.size() >> 8));
    out.push_back(static_cast<BYTE>(data.size()));
    Raw(out, data);
  }

  static void Number(Bytes& out, uint64_t n) {
    for (int shift = 56; shift >= 0; shift -= 8)
      out.push_back(static_cast<BYTE>(n >> shift));
  }

  bool Header() {
    // Standard id-ecPublicKey, named curve prime256v1 and an uncompressed
    // SEC1 point. Hash the same canonical DER SPKI used by Android.
    constexpr BYTE spki[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                             0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                             0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};
    const auto& p = pins_.binding;
    detail::Hash hash;
    Digest issuer{};
    hash.Raw(spki, sizeof(spki));
    hash.Raw(p.authority.data(), p.authority.size());
    if (!hash.Finish(issuer)) return false;
    for (std::string_view text :
         {"app.ultratel.resident.v1", "staging", "WN", kBuild, p.origin.c_str()})
      Field(prefix_, text);
    Raw(prefix_, p.installation);
    Number(prefix_, p.epoch);
    Raw(prefix_, pins_.image);
    Raw(prefix_, pins_.signer);
    Raw(prefix_, p.device);
    Raw(prefix_, issuer);
    Raw(prefix_, owner_);
    return true;
  }

  static uint64_t Read64(const BYTE* data) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value = (value << 8) | data[i];
    return value;
  }

  bool Revision(const Bytes& frame, uint64_t& n) const {
    n = 0;
    if (frame.empty()) return true;
    const auto& p = pins_.binding;
    if (frame.size() != 98 || std::memcmp(frame.data(), "UER\1", 4) ||
        std::memcmp(frame.data() + 4, p.installation.data(), 32) ||
        Read64(frame.data() + 36) != p.epoch || frame[52] || frame[53] != 44 ||
        std::memcmp(frame.data() + 54, "ULE\1", 4)) return false;
    n = Read64(frame.data() + 44);
    return n && n <= kMaxCounter && Read64(frame.data() + 58) == n &&
           std::any_of(frame.begin() + 66, frame.end(), [](BYTE b) { return b != 0; });
  }

  static uint64_t Tick() {
    using namespace std::chrono;
    const auto now = duration_cast<microseconds>(steady_clock::now().time_since_epoch());
    return now.count() > 0 ? static_cast<uint64_t>(now.count()) : 0;
  }

  void Interrupt(bool uncertain) noexcept {
    if (uncertain) uncertain_.store(true);
    stopped_.store(true);
  }

  bool Current() const {
    if (stopped_.load() || !detail::Unlocked()) return false;
    const uint64_t now = Tick();
    return now && now >= started_ && now < deadline_ && !stopped_.load();
  }

  bool Permit(const Request& request, const JournalReply& reply, Digest& digest) const {
    const auto& head = reply.head;
    const uint64_t at = reply.utc_micros / 1000000;
    uint64_t revision = 0;
    if (!head.allowed || head.revoked || !head.from || head.from > at ||
        at >= head.until || head.until > kMaxUtc || head.until - head.from > 86400 ||
        reply.until_micros > head.until * 1000000 ||
        head.catalog_pristine != head.catalog.empty() ||
        !detail::CatalogRevision(head.catalog, revision)) return false;
    if (request.use == Use::catalog_transition) {
      uint64_t prior = 0;
      if (request.previous != catalog_ || request.next != head.catalog ||
          !detail::CatalogRevision(catalog_, prior) || revision <= prior) return false;
    } else if (request.use != Use::open && head.catalog != catalog_) {
      return false;
    }
    return PermitDigest(pins_.binding, request, head, digest) &&
           detail::VerifyP256(pins_.binding.authority, digest, head.signature);
  }

  bool Issue(std::string_view op, const Row* row = nullptr,
             const Request* native = nullptr, SignedHead* result = nullptr,
             JournalReceipt* receipt = nullptr) {
    // The exchange and proof callbacks are external. Reject recursive
    // use, including a probe made while validating another proposal.
    if (issuing_.exchange(true)) {
      Interrupt(true);
      return false;
    }
    struct Issuance {
      std::atomic<bool>& flag;
      ~Issuance() { flag.store(false); }
    } issuance{issuing_};
    const bool terminal = op == "CLOSE" || op == "FENCE";
    const bool claim = op == "CLAIM";
    if (!captured_ || prefix_.empty() || (native != nullptr) != (result != nullptr))
      return false;
    Digest challenge{};
    if (native) {
      if (native->owner != owner_ || !detail::Nonzero(native->challenge)) return false;
      challenge = native->challenge;
    } else if (!detail::Random(challenge)) {
      return false;
    }
    Bytes wire = prefix_;
    Raw(wire, challenge);
    Field(wire, op);
    // Bind any liveness or clock read during a proposal to its exact
    // ancestry, including the decision after the one-use vote.
    if (!row && !terminal && !claim) {
      if (state_ == State::empty) {
        if (decision_ || !pending_.previous.empty() || !pending_.next.empty() ||
            detail::Nonzero(pending_.digest)) return false;
      } else {
        uint64_t previous = 0, next = 0;
        const bool committed = state_ == State::swapped || state_ == State::published ||
                               (state_ == State::confirmed && decision_);
        const bool voted = state_ == State::voted || state_ == State::ready || committed;
        if (!detail::Nonzero(pending_.digest) ||
            !Revision(pending_.previous, previous) || !Revision(pending_.next, next) ||
            previous >= kMaxCounter || next != previous + 1 ||
            voted != decision_.has_value() || (decision_ && !detail::Nonzero(*decision_)) ||
            current_ != (committed ? pending_.next : pending_.previous)) return false;
        row = &pending_;
      }
    }
    if (row) {
      Field(wire, row->previous);
      Field(wire, row->next);
      Field(wire, row->digest);
    } else {
      wire.insert(wire.end(), 6, 0);
    }
    if (row == &pending_ && decision_) {
      Field(wire, *decision_);
    } else {
      wire.insert(wire.end(), 2, 0);
    }

    if (!terminal && (!detail::Unlocked() || stopped_.load())) return false;
    const uint64_t start = Tick();
    if (!start || (!terminal && !claim && (start < started_ || start >= deadline_)))
      return false;
    std::optional<Request> copy;
    if (native) copy = *native;
    if (!terminal && stopped_.load()) return false;
    const JournalReply reply = exchange_(wire, std::move(copy));
    const auto& head = reply.head;
    const uint64_t at = reply.utc_micros;
    const uint64_t until = reply.until_micros;
    uint64_t revision = 0;
    if (reply.serial <= serial_ || !at || at < utc_ || until <= at ||
        until > 253402300799999999ULL || head.entry_pristine != head.entry.empty() ||
        !Revision(head.entry, revision)) return false;
    Bytes body;
    Number(body, reply.serial);
    Number(body, at);
    Number(body, until);
    body.push_back(static_cast<BYTE>(head.entry_pristine ? 1 : 2));
    Raw(body, head.entry);
    if (native) {
      Digest permit{};
      if (!Permit(*native, reply, permit)) return false;
      Raw(body, permit);
    }
    detail::Hash hash;
    Digest digest{};
    hash.Raw(wire.data(), wire.size());
    hash.Raw(body.data(), body.size());
    if (!hash.Finish(digest) ||
        !detail::VerifyP256(pins_.binding.authority, digest, reply.signature)) return false;
    if (terminal) {
      uint64_t prior = 0;
      if (!Revision(current_, prior) ||
          (head.entry != current_ && (op == "CLOSE" || revision <= prior)))
        return false;
    } else {
      const bool transition = native && native->use == Use::transition;
      if (!claim && head.entry != (transition ? pending_.next : current_)) return false;
      if (stopped_.load() || !detail::Unlocked()) return false;
    }

    // Secure UTC is always signed. Local monotonic time can only subtract
    // from the budget, including time in the exchange and CNG verification.
    const uint64_t finish = Tick();
    // Only a new native permit can renew its window. A time sample or
    // receipt cannot refresh it. While held even new permits only shorten it.
    const bool holding = state_ != State::empty && state_ != State::staged;
    const bool constrain = !terminal && !claim && (!native || holding);
    uint64_t horizon = until;
    if (constrain && expiry_ < horizon) horizon = expiry_;
    if (!terminal && catalog_until_ && catalog_until_ < horizon) horizon = catalog_until_;
    if (finish < start || at >= horizon || horizon - at > UINT64_MAX - start)
      return false;
    uint64_t limit = start + (horizon - at);
    if (!terminal && !claim &&
        (finish >= deadline_ || at >= expiry_ || stopped_.load())) return false;
    if (constrain && deadline_ < limit) limit = deadline_;
    if (!terminal && catalog_until_) {
      if (!LimitCatalog(start, at)) return false;
      if (catalog_deadline_ < limit) limit = catalog_deadline_;
    }
    if (finish >= limit) return false;
    current_ = head.entry;
    if (native) {
      catalog_ = head.catalog;
      *result = head;
    }
    serial_ = reply.serial;
    utc_ = at;
    expiry_ = horizon;
    started_ = start;
    deadline_ = limit;
    if (receipt) {
      Raw(body, reply.signature);
      *receipt = {std::move(wire), std::move(body), at, current_};
    }
    return terminal || Current();
  }

  bool Claim(const Digest& owner, const Installation& binding) noexcept override {
    return detail::CheckedJournalCall([&] {
      const auto& p = pins_.binding;
      if (captured_ || stopped_.load() || !detail::Nonzero(owner) ||
          binding.installation != p.installation || binding.epoch != p.epoch ||
          binding.origin != p.origin || binding.catalog_key != p.catalog_key ||
          binding.catalog_digest != p.catalog_digest ||
          binding.authority != p.authority || binding.device != p.device) return false;
      captured_ = true;
      owner_ = owner;
      return Header() && Issue("CLAIM");
    });
  }

  uint64_t CurrentUtc(const Digest& owner) noexcept override {
    const bool valid = detail::CheckedJournalCall([&] {
      return owner == owner_ && Issue("UTC");
    });
    return valid ? utc_ / 1000000 : 0;
  }

  bool Journal(const Request& request, SignedHead& result) {
    Row row{request.previous, request.next, request.journal};
    uint64_t before = 0, after = 0, floor = 0;
    if (!detail::Nonzero(row.digest) || !Revision(row.previous, before) ||
        !Revision(row.next, after) || after != before + 1 ||
        !Revision(current_, floor)) return false;
    if (request.use == Use::journal_append) {
      if (state_ != State::empty || row.previous != current_ ||
          !Issue("APPEND_ROW", &row, &request, &result)) return false;
      pending_ = std::move(row);
      state_ = State::staged;
      return true;
    }
    if (after > floor) {
      if ((state_ != State::staged && state_ != State::held) ||
          row.previous != current_ || row.next != pending_.next ||
          row.digest != pending_.digest) return false;
    } else if (after == floor && row.next != current_) {
      return false;
    }
    if (row.next == pending_.next && row.digest != pending_.digest) return false;
    if (!Issue("READ_ROW", &row, &request, &result)) return false;
    read_digest_ = row.digest;
    return true;
  }

  bool Authorize(const Request& request, SignedHead& result) noexcept override {
    return detail::CheckedJournalCall([&] {
      switch (request.use) {
        case Use::open: return Issue("OPEN", nullptr, &request, &result);
        case Use::read: return Issue("READ", nullptr, &request, &result);
        case Use::live: return Issue("LIVE", nullptr, &request, &result);
        case Use::catalog_read: return Issue("CATALOG_READ", nullptr, &request, &result);
        case Use::catalog_confirm:
          return Issue("CATALOG_CONFIRM", nullptr, &request, &result);
        case Use::proof_open: return Issue("PROOF_OPEN", nullptr, &request, &result);
        case Use::proof_sign: return Issue("PROOF_SIGN", nullptr, &request, &result);
        case Use::proof_confirm: return Issue("PROOF_CONFIRM", nullptr, &request, &result);
        case Use::journal_read:
        case Use::journal_append: return Journal(request, result);
        case Use::advance:
          if (state_ != State::voted || !Issue("ADVANCE", &pending_, &request, &result))
            return false;
          state_ = State::ready;
          return true;
        case Use::confirm:
          if (state_ != State::swapped || !Issue("CONFIRM", &pending_, &request, &result))
            return false;
          state_ = State::published;
          return true;
        default: return false;
      }
    });
  }

  bool Advance(const Request& request, SignedHead& result) noexcept override {
    return detail::CheckedJournalCall([&] {
      if (request.use == Use::catalog_transition)
        return state_ == State::empty && request.previous == catalog_ &&
               Issue("CATALOG_TRANSITION", nullptr, &request, &result);
      if (request.use != Use::transition || state_ != State::ready ||
          !decision_ || request.previous != current_ ||
          request.previous != pending_.previous || request.next != pending_.next ||
          !Issue("TRANSITION", &pending_, &request, &result)) return false;
      state_ = State::swapped;
      return true;
    });
  }

  bool LimitCatalog(uint64_t start, uint64_t at) {
    if (at >= catalog_until_ || catalog_until_ - at > UINT64_MAX - start) return false;
    const uint64_t limit = start + (catalog_until_ - at);
    if (!catalog_deadline_ || limit < catalog_deadline_) catalog_deadline_ = limit;
    return true;
  }

  bool BindCatalog(uint64_t until) {
    if (!until || until > kMaxUtc) return false;
    const uint64_t micros = until * 1000000;
    if (catalog_until_ && catalog_until_ != micros) return false;
    catalog_until_ = micros;
    if (!LimitCatalog(started_, utc_)) return false;
    if (catalog_deadline_ < deadline_) deadline_ = catalog_deadline_;
    if (catalog_until_ < expiry_) expiry_ = catalog_until_;
    return Current();
  }

  bool MatchesRead(const Bytes& encrypted) {
    Digest digest{};
    const bool matched = detail::Nonzero(read_digest_) &&
        detail::Sha256(encrypted.data(), encrypted.size(), digest) && digest == read_digest_;
    read_digest_.fill(0);
    return matched;
  }

  bool Staged(const Digest& digest) const {
    return state_ == State::staged && pending_.digest == digest &&
           pending_.previous == current_;
  }

  void ClearRow() noexcept {
    if (decision_) SecureZeroMemory(decision_->data(), decision_->size());
    decision_.reset();
    pending_ = {};
    read_digest_.fill(0);
    state_ = State::empty;
  }

  bool Withdraw(const Digest& digest) {
    if (!Staged(digest) || !Issue("WITHDRAW", &pending_)) return false;
    ClearRow();
    return true;
  }

  bool Hold(const Digest& digest) {
    if (!Staged(digest) || !Issue("HOLD", &pending_)) return false;
    state_ = State::held;
    return true;
  }

  bool Vote(uint64_t expected, const EntryRecord::Anchor& anchor, const Digest& vote) {
    uint64_t prior = 0;
    if (state_ != State::held || !Current() || !Revision(current_, prior) ||
        prior != expected || !detail::Nonzero(vote) ||
        !std::equal(anchor.begin(), anchor.end(), pending_.next.begin() + 54)) return false;
    decision_ = vote;
    state_ = State::voted;
    return true;
  }

  bool Refuse() {
    if (state_ != State::held || decision_ || !Issue("REFUSE", &pending_)) return false;
    state_ = State::refused;
    return true;
  }

  bool Confirm(JournalReceipt& receipt) {
    if (state_ != State::published && state_ != State::refused) return false;
    const auto op = state_ == State::published ? "ACK_PUBLISHED" : "ACK_REFUSED";
    if (!Issue(op, &pending_, nullptr, nullptr, &receipt)) return false;
    state_ = State::confirmed;
    return true;
  }

  bool Release() {
    if (state_ != State::confirmed || !Issue("RELEASE", &pending_)) return false;
    ClearRow();
    return true;
  }

  bool Revoke(const Digest& owner, bool uncertain) noexcept override {
    if (!captured_ || owner != owner_) return false;
    const bool fence = !stopped_.exchange(true) || uncertain ||
                       uncertain_.load() || state_ != State::empty;
    const bool released = detail::CheckedJournalCall([&] {
      return Issue(fence ? "FENCE" : "CLOSE");
    });
    captured_ = false;
    ClearRow();
    SecureZeroMemory(owner_.data(), owner_.size());
    if (!prefix_.empty()) SecureZeroMemory(prefix_.data(), prefix_.size());
    if (!current_.empty()) SecureZeroMemory(current_.data(), current_.size());
    released_.store(released);
    return released;
  }

  const JournalPins pins_;
  const JournalSupervisor exchange_;
  Digest owner_{};
  Bytes prefix_;
  Bytes current_;
  Bytes catalog_;
  uint64_t serial_ = 0;
  uint64_t utc_ = 0;
  uint64_t expiry_ = 0;
  uint64_t started_ = 0;
  uint64_t deadline_ = 0;
  uint64_t catalog_until_ = 0;
  uint64_t catalog_deadline_ = 0;
  Digest read_digest_{};
  Row pending_;
  State state_ = State::empty;
  std::optional<Digest> decision_;
  bool captured_ = false;
  std::atomic<bool> issuing_{false};
  std::atomic<bool> stopped_{false};
  std::atomic<bool> uncertain_{false};
  std::atomic<bool> released_{false};
};

}  // namespace ultratel::wn
