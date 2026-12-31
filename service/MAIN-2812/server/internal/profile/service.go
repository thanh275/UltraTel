package profile

import (
	"maps"
	"regexp"
	"strings"
	"time"
	c "ultratel.local/chat/internal/chatcore"
)

type Field string

const (
	Phone    Field = "phone"
	Username Field = "username"
	Avatar   Field = "avatar"
	Bio      Field = "bio"
	Online   Field = "online"
	Last     Field = "last"
	Read     Field = "read"
	Message  Field = "message"
	Call     Field = "call"
	Invite   Field = "invite"
)

type Rule struct {
	Audience    string
	Allow, Deny map[c.Key]bool
}
type Settings struct {
	Theme, Locale, Wallpaper string
	Size                     int
	Revision                 uint64
}
type Person struct {
	Key                                    c.Key
	Active                                 bool
	Name, Username, Phone, Avatar, Bio, QR string
	Online                                 bool
	Last                                   time.Time
	Version                                uint64
	Settings                               Settings
	Rules                                  map[Field]Rule
	Blocks, Contacts                       map[c.Key]bool
}
type Claim struct {
	Holder c.Key
	Until  time.Time
}

// Store reserves lowercase username and profile change atomically. The maps
// here are an immutable transaction snapshot, never the public DTO.
type Directory struct {
	People   map[c.Key]Person
	Names    map[string]Claim
	Reserved map[string]bool
}

func (d Directory) Live(k c.Key) bool {
	p, ok := d.People[k]
	return ok && k.Valid() && p.Key == k && p.Active
}
func (d Directory) Blocked(a, b c.Key) bool {
	return !d.Live(a) || !d.Live(b) || d.People[a].Blocks[b] || d.People[b].Blocks[a]
}
func known(f Field) bool {
	switch f {
	case Phone, Username, Avatar, Bio, Online, Last, Read, Message, Call, Invite:
		return true
	}
	return false
}
func validAudience(audience string) bool {
	return audience == "everyone" || audience == "contacts" || audience == "nobody"
}
func one(p Person, viewer c.Key, f Field) bool {
	rule, set := p.Rules[f]
	if !set {
		return f != Invite || p.Contacts[viewer]
	}
	if !validAudience(rule.Audience) || rule.Deny[viewer] {
		return false
	}
	if rule.Allow[viewer] {
		return true
	}
	return rule.Audience == "everyone" || rule.Audience == "contacts" && p.Contacts[viewer]
}
func (d Directory) ResolvePolicy(owner, viewer c.Key, f Field) bool {
	if !known(f) || d.Blocked(owner, viewer) {
		return false
	}
	if owner == viewer {
		return true
	}
	if !one(d.People[owner], viewer, f) {
		return false
	}
	return f != Online && f != Read || one(d.People[viewer], owner, f)
}
func (d Directory) edit(a c.Actor, version uint64) (Person, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return Person{}, c.Denied
	}
	p := d.People[a.Key()]
	if p.Version != version {
		return Person{}, c.Stale
	}
	v, e := c.Next(version)
	if e != nil {
		return Person{}, e
	}
	p.Version = v
	return p, nil
}
func (d Directory) SetRule(a c.Actor, version uint64, f Field, r Rule) (Person, error) {
	p, e := d.edit(a, version)
	if e != nil {
		return Person{}, e
	}
	if !known(f) || !validAudience(r.Audience) {
		return Person{}, c.Invalid
	}
	for k, v := range r.Allow {
		if !v || !d.Live(k) || k == p.Key || r.Deny[k] {
			return Person{}, c.Invalid
		}
	}
	for k, v := range r.Deny {
		if !v || !d.Live(k) || k == p.Key {
			return Person{}, c.Invalid
		}
	}
	p.Rules = maps.Clone(p.Rules)
	if p.Rules == nil {
		p.Rules = make(map[Field]Rule)
	}
	p.Rules[f] = Rule{r.Audience, maps.Clone(r.Allow), maps.Clone(r.Deny)}
	return p, nil
}
func (d Directory) Block(a c.Actor, version uint64, target c.Key, on bool) (Person, error) {
	p, e := d.edit(a, version)
	if e != nil {
		return Person{}, e
	}
	if target == p.Key || !target.Valid() || on && !d.Live(target) {
		return Person{}, c.Invalid
	}
	p.Blocks = maps.Clone(p.Blocks)
	if p.Blocks == nil {
		p.Blocks = map[c.Key]bool{}
	}
	if on {
		p.Blocks[target] = true
	} else {
		delete(p.Blocks, target)
	}
	return p, nil
}

type Public struct {
	Name, Username, Phone, Avatar, Bio, QR string
	Online                                 *bool
	Last                                   *time.Time
}

func (d Directory) Project(a c.Actor, key c.Key) (Public, error) {
	v := a.Key()
	if a.Authorize() != nil || d.Blocked(key, v) {
		return Public{}, c.Denied
	}
	p := d.People[key]
	out := Public{Name: p.Name, QR: p.QR}
	if d.ResolvePolicy(key, v, Phone) {
		out.Phone = p.Phone
	}
	if d.ResolvePolicy(key, v, Username) {
		out.Username = p.Username
	}
	if d.ResolvePolicy(key, v, Avatar) {
		out.Avatar = p.Avatar
	}
	if d.ResolvePolicy(key, v, Bio) {
		out.Bio = p.Bio
	}
	if d.ResolvePolicy(key, v, Online) {
		out.Online = &p.Online
	}
	if d.ResolvePolicy(key, v, Last) && !p.Last.IsZero() {
		out.Last = &p.Last
	}
	return out, nil
}

var validName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{4,31}$`)

type Patch struct {
	Name, Username, Avatar, Bio string
	ClearBio                    bool `json:"clear_bio,omitempty"`
}
type Update struct {
	Person        Person
	Names         map[string]Claim
	ReleaseAvatar string
}

func (d Directory) UpdateProfile(a c.Actor, version uint64, input Patch) (Update, error) {
	p, e := d.edit(a, version)
	if e != nil {
		return Update{}, e
	}
	if input.ClearBio && input.Bio != "" {
		return Update{}, c.Invalid
	}
	k := strings.ToLower(input.Username)
	old := strings.ToLower(p.Username)
	if !validName.MatchString(input.Username) || strings.TrimSpace(input.Name) == "" || k == "admin" || k == "support" || k == "ultratel" || d.Reserved[k] {
		return Update{}, c.Invalid
	}
	if d.Names == nil {
		return Update{}, c.Unavailable
	}
	if x, ok := d.Names[k]; ok && x.Holder != p.Key && (x.Until.IsZero() || a.At.Before(x.Until)) {
		return Update{}, c.Stale
	}
	if old != "" && d.Names[old].Holder != p.Key {
		return Update{}, c.Stale
	}
	claims := map[string]Claim{k: {Holder: p.Key}}
	if old != "" && old != k {
		claims[old] = Claim{p.Key, a.At.UTC().AddDate(0, 0, 30)}
	}
	release := ""
	if p.Avatar != input.Avatar {
		release = p.Avatar
	}
	p.Avatar = input.Avatar
	p.Username = input.Username
	p.Name = strings.TrimSpace(input.Name)
	p.Bio = input.Bio
	return Update{p, claims, release}, nil
}
func (d Directory) SaveSettings(a c.Actor, expected uint64, s Settings) (Settings, error) {
	if a.Authorize() != nil || !d.Live(a.Key()) {
		return Settings{}, c.Denied
	}
	if d.People[a.Key()].Settings.Revision != expected {
		return Settings{}, c.Stale
	}
	if s.Theme != "system" && s.Theme != "light" && s.Theme != "dark" || s.Locale != "system" && s.Locale != "vi" && s.Locale != "en" || s.Size < 1 || s.Size > 5 {
		return Settings{}, c.Invalid
	}
	v, e := c.Next(expected)
	if e != nil {
		return Settings{}, e
	}
	s.Revision = v
	return s, nil
}
