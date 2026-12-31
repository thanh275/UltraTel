#pragma once

#include "catalog_seal.h"
#include "device_proof.h"
#include "entry_authority.h"

namespace ultratel::wn {

// One private resident per compiled WN supervisor. The caller supplies
// authenticated installation pins and an already provisioned TPM key.
// No engine, window, channel, command line or environment is consulted.
class JournalOwner final : public std::enable_shared_from_this<JournalOwner> {
 public:
  // Invoke the exact JournalPublication.takeDecision once, under HOLD.
  // false = unavailable/unknown, true + nullopt = explicit refusal, true +
  // digest = canonical projection commitment. Neither result is authority.
  using TakeDecision = std::function<bool(std::optional<Digest>&)>;

  class Publication final {
   public:
    Publication(const Publication&) = delete;
    Publication& operator=(const Publication&) = delete;
    ~Publication() {
      if (const auto owner = owner_.lock()) owner->Stop(true, this);
    }
    const uint64_t utc_micros;

   private:
    friend class JournalOwner;
    Publication(std::weak_ptr<JournalOwner> owner, uint64_t at)
        : utc_micros(at), owner_(std::move(owner)) {}
    const std::weak_ptr<JournalOwner> owner_;
  };
  using Lock = std::shared_ptr<const Publication>;

  static std::shared_ptr<JournalOwner> Open(JournalPins pins, JournalSupervisor supervisor) {
    std::shared_ptr<JournalOwner> owner;
    const bool valid = detail::CheckedJournalCall([&] {
      if (!supervisor || !detail::Nonzero(pins.image) || !detail::Nonzero(pins.signer))
        return false;
      auto authority = std::shared_ptr<EntryAuthority>(
          new EntryAuthority(std::move(pins), std::move(supervisor)));
      auto record = EntryRecord::Open(authority->pins_.binding, authority);
      if (!record || !record->Live() || !authority->Current()) return false;
      owner.reset(new JournalOwner(std::move(record), std::move(authority)));
      return true;
    });
    return valid ? owner : nullptr;
  }

  JournalOwner(const JournalOwner&) = delete;
  JournalOwner& operator=(const JournalOwner&) = delete;
  ~JournalOwner() { Stop(false); }

  // The measured release verifier still validates the full grant and
  // address. No write or device proof before CatalogSeal binds the floor.
  std::optional<CatalogSeal::Receipt> CommitCatalog(const Bytes& body, Signature signature) {
    std::optional<CatalogSeal::Receipt> receipt;
    const bool valid = Run([&] {
      if (authority_->state_ != EntryAuthority::State::empty) return false;
      receipt = CatalogSeal::Commit(*record_, body, signature);
      return receipt && authority_->BindCatalog(receipt->until);
    });
    if (!valid) return std::nullopt;
    return receipt;
  }

  std::optional<CatalogSeal::Receipt> ReadCatalog(const Bytes& body, Signature signature) {
    std::optional<CatalogSeal::Receipt> receipt;
    const bool valid = Run([&] {
      receipt = CatalogSeal::ReadBack(*record_, body, signature);
      return receipt && authority_->BindCatalog(receipt->until);
    });
    if (!valid) return std::nullopt;
    return receipt;
  }

  std::optional<std::string> Sign(const DeviceProof::Input& input) {
    std::optional<std::string> proof;
    const bool valid = Run([&] {
      proof = DeviceProof::Sign(*record_, input);
      return proof.has_value();
    });
    if (!valid) {
      if (proof && !proof->empty()) SecureZeroMemory(proof->data(), proof->size());
      return std::nullopt;
    }
    return proof;
  }

  bool Read(std::optional<EntryRecord::Snapshot>& output) {
    output.reset();
    std::optional<EntryRecord::Snapshot> snapshot;
    if (!Run([&] { return record_->Read(snapshot); })) return false;
    output = snapshot;
    return true;
  }

  std::optional<JournalReceipt> Certified() {
    JournalReceipt receipt;
    if (!Run([&] {
          return record_->Live() &&
                 authority_->Issue("CERTIFIED", nullptr, nullptr, nullptr, &receipt);
        })) return std::nullopt;
    return receipt;
  }

  uint64_t SampleUtcMicros() {
    const auto receipt = Certified();
    return receipt ? receipt->utc_micros : 0;
  }

  bool AppendJournal(Digest locator, const Bytes& encrypted) {
    return Run([&] {
      if (authority_->state_ != EntryAuthority::State::empty ||
          !record_->AppendJournal(locator, encrypted)) return false;
      // AppendJournal confirms the immutable packet through journal_read.
      return authority_->Staged(authority_->read_digest_);
    });
  }

  std::optional<Bytes> ReadJournal(Digest locator) {
    std::optional<Bytes> packet;
    const bool valid = Run([&] {
      packet = record_->ReadJournal(locator);
      return packet && authority_->MatchesRead(*packet);
    });
    if (!valid) {
      if (packet && !packet->empty()) SecureZeroMemory(packet->data(), packet->size());
      return std::nullopt;
    }
    return packet;
  }

  bool Withdraw(Digest packet_digest) {
    return Run([&] {
      return authority_->Withdraw(packet_digest) && record_->Live();
    });
  }

  Lock Hold(Digest packet_digest, TakeDecision take) {
    Lock lock;
    const bool valid = Run([&] {
      if (!take || !authority_->Staged(packet_digest)) return false;
      Digest locator{};
      std::copy_n(authority_->pending_.next.data() + 66, locator.size(), locator.data());
      // Require the exact physical packet again immediately before locking.
      auto row = record_->ReadJournal(locator);
      if (!row) return false;
      const bool matched = authority_->read_digest_ == packet_digest &&
                           authority_->MatchesRead(*row);
      SecureZeroMemory(row->data(), row->size());
      if (!matched || !authority_->Hold(packet_digest)) return false;
      lock.reset(new Publication(weak_from_this(), authority_->utc_));
      take_.swap(take);
      Gate guard(gate_);
      if (closed_ || held_) return false;
      held_ = lock.get();
      return true;
    });
    return valid ? lock : nullptr;
  }

  std::optional<uint64_t> Advance(Lock lock, uint64_t expected, EntryRecord::Anchor anchor) {
    if (!lock) return std::nullopt;
    std::optional<uint64_t> revision;
    const bool valid = Run([&] {
      std::optional<Digest> vote;
      if (!Decide(vote) || !vote || !authority_->Vote(expected, anchor, *vote))
        return false;
      revision = record_->Advance(expected, anchor);
      return revision && *revision == expected + 1;
    }, lock.get());
    if (!valid) return std::nullopt;
    return revision;
  }

  bool Refuse(Lock lock) {
    return lock && Run([&] {
      std::optional<Digest> vote;
      return Decide(vote) && !vote && authority_->Refuse();
    }, lock.get());
  }

  std::optional<JournalReceipt> Confirm(Lock lock) {
    JournalReceipt receipt;
    if (!lock || !Run([&] {
          return !take_ && record_->Live() && authority_->Confirm(receipt);
        }, lock.get())) return std::nullopt;
    return receipt;
  }

  bool Release(Lock lock) {
    if (!lock || lock->owner_.lock().get() != this) return false;
    {
      Gate guard(gate_);
      if (closed_) return authority_->released_.load();
      // A completed token never selects a later reservation.
      if (held_ != lock.get()) return true;
    }
    return Run([&] {
      if (!authority_->Release()) return false;
      Gate guard(gate_);
      held_ = nullptr;
      return !closed_;
    }, lock.get());
  }

  bool Close(bool uncertain = false) noexcept {
    const auto self = weak_from_this().lock();
    return self && Stop(uncertain);
  }

 private:
  JournalOwner(std::shared_ptr<EntryRecord> record, std::shared_ptr<EntryAuthority> authority)
      : record_(std::move(record)), authority_(std::move(authority)) {}

  struct Gate {
    explicit Gate(SRWLOCK& lock) : lock_(lock) { AcquireSRWLockExclusive(&lock_); }
    ~Gate() { ReleaseSRWLockExclusive(&lock_); }
    Gate(const Gate&) = delete;
    Gate& operator=(const Gate&) = delete;
    SRWLOCK& lock_;
  };

  bool Decide(std::optional<Digest>& decision) {
    if (!authority_->Current() || authority_->state_ != EntryAuthority::State::held ||
        !take_) return false;
    TakeDecision once;
    once.swap(take_);
    return authority_->Current() && once(decision) && authority_->Current();
  }

  // No external code under the local gate. Only the outer frame retires
  // the record. Concurrent close and reentry cancel the frame immediately.
  template <class Work>
  bool Run(Work&& work, const Publication* lock = nullptr) {
    const auto self = weak_from_this().lock();
    if (!self) return false;
    {
      Gate guard(gate_);
      if (closed_ || (lock && lock != held_)) return false;
      if (busy_) {
        closed_ = true;
        authority_->Interrupt(true);
        return false;
      }
      busy_ = true;
    }
    const bool valid = detail::CheckedJournalCall([&] {
      return authority_->Current() && work() && authority_->Current();
    });
    {
      Gate guard(gate_);
      busy_ = false;
      if (valid && !closed_) return true;
      closed_ = true;
      held_ = nullptr;
      authority_->Interrupt(true);
    }
    record_->Close();
    take_ = nullptr;
    return false;
  }

  bool Stop(bool uncertain, const Publication* abandoned = nullptr) noexcept {
    {
      Gate guard(gate_);
      if (abandoned && held_ != abandoned) return false;
      if (closed_) return authority_->released_.load();
      closed_ = true;
      authority_->Interrupt(uncertain || busy_);
      if (busy_) return false;
      held_ = nullptr;
    }
    record_->Close();
    take_ = nullptr;
    return authority_->released_.load();
  }

  const std::shared_ptr<EntryRecord> record_;
  const std::shared_ptr<EntryAuthority> authority_;
  SRWLOCK gate_ = SRWLOCK_INIT;
  bool busy_ = false;
  bool closed_ = false;
  const Publication* held_ = nullptr;  // Identity only. Never dereferenced.
  TakeDecision take_;
};

}  // namespace ultratel::wn
