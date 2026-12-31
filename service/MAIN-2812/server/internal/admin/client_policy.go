package admin

import (
	"context"
	"regexp"
	"slices"
)

// Validate editorial version pairs at import and again when used. This is
// format validation, not approval of a catalog or publication of a binary.
func (r Release) ValidVersions() bool {
	return semver.MatchString(r.Minimum) && semver.MatchString(r.Latest) && slices.Compare(version(r.Minimum), version(r.Latest)) <= 0
}

// time.Parse alone accepts spellings that PublicPolicy.fetch does not.
// Do not rewrite dates in an approved command or silently change its timezone.
var clientDate = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func clientModes(m Modes) bool {
	if m.Maintenance == "none" {
		return m.Until == "" && m.Message == (Pair{})
	}
	return clientDate.MatchString(m.Until) && validModes(m)
}

// Validate the same encoded public projection used by GET, before preview
// and on the locked write path. The largest permitted revision reserves space
// for future digit growth; only the local copy changes. A single release must
// remain repairable without requiring a complete set of other releases.
func (s Service) checkProjection(ctx context.Context, next config, x Command) error {
	if ctx.Err() != nil {
		return missing
	}
	var targets []string
	switch x.Action {
	case "release.set":
		if !platform(x.Target) {
			return invalid
		}
		targets = []string{x.Target}
	case "registration.set", "maintenance.set":
		targets = []string{"IP", "AN", "PA", "TA", "MC", "WN", "WB"}
	default:
		return nil
	}
	if !clientModes(next.Modes) {
		return invalid
	}
	next.Revision = maxSafe
	for _, target := range targets {
		if _, err := s.public(ctx, next, target); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return missing
	}
	return nil
}
