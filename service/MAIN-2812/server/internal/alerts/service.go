package alerts

import (
	"maps"
	"time"
	"ultratel.local/chat/internal/access"
	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/notify"
	p "ultratel.local/chat/internal/profile"
)

type Target struct {
	Ticket                        devices.Ticket
	Platform, Environment, Handle string
	Revision                      uint64
}

func BindTarget(a c.Actor, old Target, version uint64, platform, env, handle string, enabled bool) (Target, error) {
	if a.Authorize() != nil {
		return Target{}, c.Denied
	}
	if old.Revision != version || version != 0 && old.Ticket != a.Ticket {
		return Target{}, c.Stale
	}
	if enabled && (handle == "" || platform == "" || env == "") {
		return Target{}, c.Invalid
	}
	if !enabled {
		handle = ""
	}
	v, e := c.Next(version)
	if e != nil {
		return Target{}, e
	}
	return Target{a.Ticket, platform, env, handle, v}, nil
}
func (t Target) Live(a c.Actor) bool {
	return t.Handle != "" && t.Revision > 0 && t.Ticket == a.Ticket && a.Registry.Current(a.Ticket)
}
func (t Target) Revoke(session string) Target {
	if session != "" && session == t.Ticket.Session {
		t.Handle = ""
	}
	return t
}

type Mute struct {
	Until                      time.Time
	Forever, Mentions, Replies bool
}

func (m Mute) Active(at time.Time) bool { return m.Forever || m.Until.After(at) }

type Prefs struct {
	Owner                                                                               c.Key
	Revision                                                                            uint64
	Direct, Group, Calls, Contacts, Replies, Reactions, Mentions, Sound, Vibrate, Badge bool
	Tone, Ring                                                                          string
	ByRoom                                                                              map[string]Mute
	MuteDefaultsSet                                                                     bool
	AllowMutedMentions                                                                  bool
	AllowMutedReplies                                                                   bool
}
type Event struct {
	ID, Kind       string
	To, From       c.Key
	Room           c.Room
	Seq            uint64
	Mention, Reply bool
	Label          string
	Expires        time.Time
}

// Plan is a delivery decision, not an acknowledgement. Handle stays at the transport.
type Plan struct {
	EventID, Kind, Caller, Tone     string
	Sound, Vibrate, Badge, NeedsPIN bool
}

func DeliverAlert(a c.Actor, t Target, d p.Directory, v Prefs, x Event) (Plan, error) {
	if v.Owner != a.Key() || !t.Live(a) || a.At.IsZero() || a.Key() != x.To || !d.Live(x.To) || x.ID == "" || !x.Expires.IsZero() && !a.At.Before(x.Expires) {
		return Plan{}, c.Denied
	}
	state := a.Registry.State(a.Ticket.Scope.Device)
	if state.Block(a.At) != access.Open {
		return Plan{}, c.Denied
	}
	result := Plan{EventID: x.ID, Kind: "new_message", Sound: v.Sound, Vibrate: v.Vibrate, Badge: v.Badge, Tone: v.Tone}
	if !v.Sound {
		result.Tone = ""
	}
	switch x.Kind {
	case "call":
		if !v.Calls || !d.ResolvePolicy(x.To, x.From, p.Call) {
			return Plan{}, c.Denied
		}
		result.Kind = "ring"
		result.NeedsPIN = a.Authorize() != nil
		result.Caller = d.People[x.From].Name
		if v.Sound {
			result.Tone = v.Ring
		}
		return result, nil
	case "joined":
		if !d.People[x.To].Contacts[x.From] || !v.Contacts || !d.ResolvePolicy(x.From, x.To, p.Phone) {
			return Plan{}, c.Denied
		}
		return result, nil
	case "message", "reaction":
		if !x.Room.CanSee(x.To, x.Seq) || x.From == x.To || !d.Live(x.From) {
			return Plan{}, c.Denied
		}
		if _, ok := x.Room.Seat(x.From); !ok {
			return Plan{}, c.Denied
		}
		switch x.Room.Kind {
		case c.Group:
			if !v.Group {
				return Plan{}, c.Denied
			}
		case c.Direct:
			if !v.Direct || !d.ResolvePolicy(x.To, x.From, p.Message) {
				return Plan{}, c.Denied
			}
		default:
			return Plan{}, c.Denied
		}
		if x.Kind == "reaction" && !v.Reactions {
			return Plan{}, c.Denied
		}
		mention := x.Mention && v.Mentions && x.Room.Kind == c.Group
		reply := x.Reply && v.Replies
		if (x.Mention || x.Reply) && !mention && !reply {
			return Plan{}, c.Denied
		}
		m := v.ByRoom[x.Room.ID]
		if m.Active(a.At) && !(m.Mentions && mention || m.Replies && reply) {
			return Plan{}, c.Denied
		}
		return result, nil
	default:
		return Plan{}, c.Denied
	}
}

// A3 owns the device-security event checks. Keep control signals off the inbox.
func DeviceAlert(a c.Actor, x notify.Envelope, sink notify.Channel) error {
	return notify.Deliver(a.Registry, x, a.Ticket, a.At, sink)
}

type Notice struct {
	ID, Source, Kind, BodyRef string
	All                       bool
	To                        c.Key
}
type TrustedFeed interface{ VerifiedNotice(string) (Notice, error) }

func Official(a c.Actor, source TrustedFeed, id string, seen map[string]bool) (Notice, bool, error) {
	if a.Authorize() != nil || source == nil || id == "" {
		return Notice{}, false, c.Denied
	}
	n, e := source.VerifiedNotice(id)
	if e != nil || n.ID != id || n.BodyRef == "" || n.All && n.To != (c.Key{}) || !n.All && n.To != a.Key() {
		return Notice{}, false, c.Denied
	}
	switch n.Source {
	case "security":
		if n.All {
			return Notice{}, false, c.Denied
		}
		switch n.Kind {
		case "new_device", "wrong_pin", "locked", "identity_changed", "policy_changed", "security":
		default:
			return Notice{}, false, c.Denied
		}
	case "admin":
		switch n.Kind {
		case "maintenance", "update", "incident", "notice":
		default:
			return Notice{}, false, c.Denied
		}
	default:
		return Notice{}, false, c.Denied
	}
	if seen[id] {
		return Notice{}, false, nil
	}
	return n, true, nil
}

// Settings are viewer-owned. A room patch must not reset other room mutes.
type PreferencesInput struct {
	Kinds                 []string
	Sound, Vibrate, Badge bool
	Tone, Ring, Mode      string
	Until                 time.Time
	Mentions, Replies     bool
}

func SavePreferences(a c.Actor, old Prefs, revision uint64, x PreferencesInput, builtIn map[string]bool, room *c.Room) (Prefs, error) {
	if a.Authorize() != nil || old.Owner != a.Key() {
		return old, c.Denied
	}
	if old.Revision != revision {
		return old, c.Stale
	}
	if x.Tone == "" || x.Ring == "" || !builtIn[x.Tone] || !builtIn[x.Ring] {
		return old, c.Invalid
	}
	kinds := map[string]bool{}
	for _, k := range x.Kinds {
		if kinds[k] {
			return old, c.Invalid
		}
		switch k {
		case "direct", "group", "call", "joined", "reply", "reaction", "mention":
			kinds[k] = true
		default:
			return old, c.Invalid
		}
	}
	v, e := c.Next(revision)
	if e != nil {
		return old, e
	}
	out := Prefs{Owner: a.Key(), Revision: v, Direct: kinds["direct"], Group: kinds["group"], Calls: kinds["call"], Contacts: kinds["joined"], Replies: kinds["reply"], Reactions: kinds["reaction"], Mentions: kinds["mention"], Sound: x.Sound, Vibrate: x.Vibrate, Badge: x.Badge, Tone: x.Tone, Ring: x.Ring, ByRoom: maps.Clone(old.ByRoom)}
	out.MuteDefaultsSet, out.AllowMutedMentions, out.AllowMutedReplies = old.MuteDefaultsSet, old.AllowMutedMentions, old.AllowMutedReplies
	if room == nil {
		if x.Mode != "" || !x.Until.IsZero() {
			return old, c.Invalid
		}
		out.MuteDefaultsSet, out.AllowMutedMentions, out.AllowMutedReplies = true, x.Mentions, x.Replies
		return out, nil
	}
	if room.Check(a) != nil || room.Kind != c.Direct && room.Kind != c.Group {
		return old, c.Denied
	}
	if out.ByRoom == nil {
		out.ByRoom = map[string]Mute{}
	}
	switch x.Mode {
	case "off":
		if !x.Until.IsZero() {
			return old, c.Invalid
		}
		delete(out.ByRoom, room.ID)
	case "timed", "forever":
		if x.Mode == "timed" && !x.Until.After(a.At) || x.Mode == "forever" && !x.Until.IsZero() {
			return old, c.Invalid
		}
		out.ByRoom[room.ID] = Mute{Until: x.Until, Forever: x.Mode == "forever", Mentions: x.Mentions, Replies: x.Replies}
	default:
		return old, c.Invalid
	}
	return out, nil
}
