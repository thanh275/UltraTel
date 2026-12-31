package identity

// A pending plan has no Commit yet. Check the opaque flow's original binding
// before making any D1 decision, including pending and invitation redemption.
func (f Flow) MatchesRegistration(id string) bool {
	return id != "" && f.req.FlowID == id && f.req.Platform.Mobile() &&
		(f.req.Purpose == Signup || f.req.Purpose == Replace) &&
		(f.step == Profile || f.step == Pending) && f.smsOK && f.mailOK
}
