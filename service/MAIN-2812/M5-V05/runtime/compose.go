package m5runtime

import (
	"database/sql"
	"time"

	"ultratel.local/chat/internal/admin"
)

// Only compose capabilities. No networking, customer data, DB writes or
// imports of runtime configuration. The supervisor must still apply role grants.
func baseChannel(db *sql.DB, ownerOrigin, publicOrigin string, verified *CatalogTrust) (Channel, error) {
	if !verified.validAt(time.Now()) || verified.invitations || verified.directory != nil {
		return Channel{}, unavailable
	}
	c := Channel{Service: admin.Service{DB: db, Origin: ownerOrigin, Environment: verified.environment, Trust: verified}, PublicOrigin: publicOrigin}
	head, _, e := c.check()
	if e != nil || head.Hostname() != verified.ownerHost {
		return Channel{}, unavailable
	}
	return c, nil
}
func PolicyChannel(readOnly *sql.DB, ownerOrigin, publicOrigin string, verified *CatalogTrust) (Channel, error) {
	return baseChannel(readOnly, ownerOrigin, publicOrigin, verified)
}
func OwnerChannel(store *sql.DB, ownerOrigin, publicOrigin string, verified *CatalogTrust, auth *OwnerAuth, directory PhoneDirectory, fences admin.Fences) (Channel, error) {
	c, e := baseChannel(store, ownerOrigin, publicOrigin, verified)
	if e != nil || auth == nil || auth.verifier == nil || auth.identity.Environment != c.Service.Environment || fences == nil {
		return Channel{}, unavailable
	}
	private, e := verified.ForOwner(directory)
	if e != nil {
		return Channel{}, unavailable
	}
	c.Service.Owner = auth.identity.Owner
	c.Service.MacSHA256 = auth.identity.Mac
	c.Service.Auth = auth
	c.Service.Trust = private
	c.Service.Fences = fences
	return c, nil
}
func RegistrationService(store *sql.DB, verified *CatalogTrust) (admin.Service, error) {
	if store == nil || !verified.validAt(time.Now()) {
		return admin.Service{}, unavailable
	}
	registration, e := verified.ForRegistration()
	if e != nil {
		return admin.Service{}, unavailable
	}
	return admin.Service{DB: store, Environment: verified.environment, Trust: registration}, nil
}
