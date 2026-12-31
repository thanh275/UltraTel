package backup

import "time"

// AdmissionDeadline returns the immutable local cutoff established during
// admission from the caller, the signed grant and both server clocks. Keep the
// monotonic component intact. This is an in-process limit only. It neither
// refreshes approval nor replaces a live Now or Pinned proof at handoff.
// Safe inside Current: no callbacks, I/O, locks or reservations.
func (a *ArchiveAdapter) AdmissionDeadline() (time.Time, bool) {
	if !a.inScope() {
		return time.Time{}, false
	}
	return a.deadline, true
}
