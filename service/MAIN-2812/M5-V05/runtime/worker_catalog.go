package m5runtime

import "time"

// Require the original verified catalog, not an invitation or owner capability.
// No hostnames, directory handles or verification material leave the package.
func (v *CatalogTrust) WorkerValid(environment string) bool {
	return v.validAt(time.Now()) && label.MatchString(environment) && v.environment == environment && v.directory == nil && !v.invitations
}
