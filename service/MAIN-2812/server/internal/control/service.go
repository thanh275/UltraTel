package control

import (
	"time"
	"ultratel.local/chat/internal/access"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/identity"
)

// Only the trusted boundary constructs an input. The unit of work supplies a
// locked snapshot, canonical time, device binding and a fresh server-side session.
type Input struct {
	Scope      access.Scope
	Operation  string
	Current    devices.Ticket
	NewSession string
	Info       devices.Info
}
type Snapshot struct {
	Registry devices.Registry
	Flow     identity.Flow
}
type Result struct {
	Status  access.Status
	Ticket  devices.Ticket
	Restart *access.Request
	Until   time.Time
}
type Mutation struct {
	Next   Snapshot
	Outbox []devices.Event
	Reply  Result
	// Issued only on the detached SQL apply callback after verdict replay.
	actor *RestartActor
	// Only the SQL writer can bind a verified fresh email flow to this verdict.
	verifiedLogin bool
	observation   *pinObservation

	// Keep the server observation paired to its original input across the
	// detached host projection. A caller cannot turn a session PIN into
	// a fresh denial by substituting a new session or a different clock.
	pinInput    Input
	attemptedAt time.Time
}

// AttemptedAt is the locked server decision time of an Unlock turn,
// including a blocked gate. Other mutations have no PIN observation.
func (m Mutation) AttemptedAt() time.Time { return m.attemptedAt }

// Only an independently admitted, ticketless PIN denial treats a retained
// unrevoked session as history. Open, restart and every current-session turn
// continue to use the ordinary session checks. A revoked row has no digest.
func historicalPINDenial(in Input, d devices.Device, out Result) bool {
	return in.NewSession != "" && in.Current == (devices.Ticket{}) && in.NewSession != d.Session &&
		d.Session != "" && !d.Revoked && !d.Unlocked && d.ID == in.Scope.Device && d.Info.Platform == in.Info.Platform &&
		out.Ticket == (devices.Ticket{}) && out.Restart == nil && out.Until.Equal(d.Attempts.Until) &&
		(out.Status == access.Wrong || out.Status == access.Timed || out.Status == access.RemoteLocked)
}

// PINProjection returns the decision time and whether the projection is
// retaining history. Zero time rejects an unbound or substituted decision.
// The SQL writer separately replays the verdict under its original grant.
func (m Mutation) PINProjection(in Input) (time.Time, bool) {
	at := m.attemptedAt
	if at.IsZero() || m.pinInput != in || !in.Scope.Valid() || in.Operation == "" {
		return time.Time{}, false
	}
	id := in.Scope.Device
	r := m.Next.Registry
	// A link challenge never exempts a retained session from a live
	// expiry check. The sealed login decision is writer-owned.
	history := m.verifiedLogin && historicalPINDenial(in, r.Machines[id], m.Reply)
	if m.verifiedLogin && (m.observation == nil || m.observation.at != at || m.observation.input != in || m.observation.owner != r.Owner || !m.observation.login) {
		return time.Time{}, false
	}
	if history && (m.observation.flow != m.Next.Flow || !m.Next.Flow.MatchesDevice(id, in.Info.Platform) || !m.Next.Flow.CanEnterPIN(at, r.Owner, id)) {
		return time.Time{}, false
	}
	return at, history
}

// Commit once or return the existing result for an identical bound operation.
// Recheck generation, session, expiry and revocation on delivery, even on a retry.
type Unit interface {
	Once(Input, func(Snapshot, time.Time) (Mutation, error)) (Result, error)
}

func Unlock(tx Unit, in Input, proof access.Verifier) (Result, error) {
	if tx == nil || proof == nil || !in.Scope.Valid() || in.Operation == "" {
		return Result{}, identity.Unavailable
	}
	return tx.Once(in, func(s Snapshot, at time.Time) (Mutation, error) {
		r := s.Registry.Copy()
		id := in.Scope.Device
		gate := r.State(id)
		if gate.Scope != in.Scope {
			return Mutation{}, identity.Stale
		}
		fresh := in.NewSession != ""
		if fresh {
			if in.Current != (devices.Ticket{}) || !s.Flow.MatchesDevice(id, in.Info.Platform) || !s.Flow.CanEnterPIN(at, r.Owner, id) {
				return Mutation{}, identity.Denied
			}
			if gate.Revoked {
				prior := r.Machines[id]
				// An old revocation may be challenged only through a fresh
				// login, never an old ticket or a linked desktop QR. IP/AN
				// use the independent signed MailPIN admission exclusively.
				if prior.ID != id || prior.Unlocked || prior.Info.Platform != in.Info.Platform || prior.Session == in.NewSession ||
					prior.Attempts.RevokedFailureAt != 0 && !prior.PendingRetry() ||
					!s.Flow.MatchesPINClass("login", in.Info.Platform) && in.Info.Platform != "IP" && in.Info.Platform != "AN" {
					return Mutation{}, identity.Denied
				}
				gate.Revoked = false // Local challenge gate only. The device stays revoked.
			}
		} else if !r.Current(in.Current) || in.Current.Scope != in.Scope {
			return Mutation{}, identity.Denied
		}
		o, valid := decisionObservation(proof)
		if !valid || o != nil && (o.input != in || o.at != at || o.flow != s.Flow || o.owner != r.Owner) {
			return Mutation{}, identity.Denied
		}
		d := access.EvaluateGate(gate, at, in.Operation, proof)
		reply := Result{Status: d.Status, Until: d.Attempts.Until}
		var events []devices.Event
		switch d.Status {
		case access.Wrong:
			failed, err := r.RecordPINFailure(in.Scope, in.Info, at, fresh)
			if err != nil || failed.Attempts.Failures != d.Attempts.Failures || failed.Attempts.Until != d.Attempts.Until || failed.Notify != d.Notify {
				return Mutation{}, identity.Stale
			}
			if at.Before(d.Attempts.Until) {
				reply.Status = access.Timed
			}
			if d.Notify {
				n := r.Event("wrong_pin", id)
				n.FailNo = d.Attempts.Failures
				events = append(events, n)
			}
		case access.Open:
			var err error
			if fresh {
				if s.Flow.Consume(at, r.Owner, id) != nil {
					return Mutation{}, identity.Stale
				}
				reply.Ticket, err = r.Admit(in.Scope, in.NewSession, in.Info, at)
				events = append(events, r.Event("new_device", id))
			} else {
				reply.Ticket, err = r.Reopen(in.Current, at)
			}
			if err != nil {
				return Mutation{}, err
			}
		case access.Restart:
			if fresh {
				if err := r.ObserveFlowRestart(in.Scope, in.Info, at, s.Flow); err != nil {
					return Mutation{}, err
				}
				if s.Flow.Consume(at, r.Owner, id) != nil {
					return Mutation{}, identity.Stale
				}
			} else if r.Relock(in.Current) != nil {
				return Mutation{}, identity.Stale
			}
			reply.Restart = &access.Request{Scope: in.Scope, Operation: in.Operation}
		case access.RemoteLocked, access.Timed: // do not consume proofs or increment counters
		default:
			return Mutation{}, identity.Denied
		}
		s.Registry = r
		return Mutation{Next: s, Outbox: events, Reply: reply, pinInput: in, attemptedAt: at, observation: o, verifiedLogin: o != nil && o.login}, nil
	})
}

// The persistence adapter must atomically enforce expected owner/unique names,
// apply retirement on replacement, save flow, credentials, registry and receipt.
// Never issue a ticket to a caller until the whole transaction commits.
type RegistrationPlan struct {
	Flow     identity.Flow
	Pending  bool
	Expected identity.Owner
	Intent   identity.Commit
	Registry devices.Registry
	First    devices.Ticket
}

type Enroll struct {
	Operation, Device, Session string
	Info                       devices.Info
	Profile                    identity.Registration
	Policy                     identity.Policy
}

func Register(s Snapshot, in Enroll, at time.Time, authority identity.EnrollmentAuthority) (RegistrationPlan, error) {
	empty := RegistrationPlan{}
	if in.Operation == "" || in.Session == "" || !s.Flow.MatchesDevice(in.Device, in.Info.Platform) || !in.Info.Platform.Mobile() || at.IsZero() {
		return empty, identity.Denied
	}
	for _, d := range s.Registry.Machines {
		if d.Session == in.Session {
			return empty, identity.Stale
		}
	}
	intent, err := s.Flow.CompleteRegistration(at, s.Registry.Owner, in.Profile, in.Policy, authority)
	if err != nil {
		return empty, err
	}
	plan := RegistrationPlan{Flow: s.Flow, Expected: s.Registry.Owner}
	if s.Flow.Step() == identity.Pending {
		plan.Pending = true
		return plan, nil
	}
	if s.Flow.Step() != identity.Done || intent.New.ID == "" || intent.Supersedes != s.Registry.Owner.ID || intent.RevokeOld != (s.Registry.Owner.ID != "") {
		return empty, identity.Stale
	}
	plan.Intent = intent
	plan.Registry = devices.Registry{Owner: intent.New, EraseSet: true, Machines: make(map[string]devices.Device)}
	plan.First, err = plan.Registry.Admit(plan.Registry.Scope(in.Device), in.Session, in.Info, at)
	if err != nil {
		return empty, err
	}
	return plan, nil
}

// Plan an edit against the same unlocked session that supplied the open-PIN grant.
// Return the complete mutation for one conditional transaction, not partial writes.
func CommitEdit(s Snapshot, actor devices.Ticket, grant identity.Grant, at time.Time, authority identity.EnrollmentAuthority) (Mutation, error) {
	r := s.Registry.Copy()
	if !r.Authorize(actor, at) || grant.Device != actor.Scope.Device || grant.Session != actor.Session || grant.Epoch != actor.Epoch || grant.Owner != r.Owner || !s.Flow.MatchesDevice(grant.Device, r.Machines[grant.Device].Info.Platform) {
		return Mutation{}, identity.Denied
	}
	next, err := s.Flow.Change(at, r.Owner, grant, authority)
	if err != nil {
		return Mutation{}, err
	}
	changed := next.PinEpoch != r.Owner.PinEpoch
	r.Owner = next
	kind := "identity_changed"
	if changed {
		kind = "policy_changed"
		if grant.Purpose == identity.ErasePIN {
			r.EraseSet = true
		}
		for id, d := range r.Machines {
			if d.Revoked || d.Session == "" {
				continue
			}
			if d.ID != id || d.Epoch == 0 || d.Epoch == ^uint64(0) || d.Revision == ^uint64(0) {
				return Mutation{}, identity.Stale
			}
			d.Revision++
			d.Epoch++
			d.Unlocked = false
			r.Machines[id] = d
		}
	}
	s.Registry = r
	return Mutation{Next: s, Outbox: []devices.Event{r.Event(kind, grant.Device)}}, nil
}
