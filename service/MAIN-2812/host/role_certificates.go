package host

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"reflect"
	"time"
)

// RoleCertificate pins a role's leaf and ordered intermediates in DER format.
type RoleCertificate struct {
	Role   string
	Chain  [][]byte
	Signer crypto.Signer `json:"-"`
}

func roleCertificateChain(role RoleCertificate, roots *x509.CertPool, now, until time.Time) ([][]byte, *x509.Certificate, bool) {
	if len(role.Chain) == 0 || len(role.Chain) > 6 || role.Signer == nil {
		return nil, nil, false
	}
	v := reflect.ValueOf(role.Signer)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return nil, nil, false
		}
	}
	chain := make([][]byte, len(role.Chain))
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	for i, der := range role.Chain {
		if len(der) == 0 || len(der) > 64<<10 {
			return nil, nil, false
		}
		chain[i] = bytes.Clone(der)
		cert, err := x509.ParseCertificate(chain[i])
		if err != nil || !bytes.Equal(cert.Raw, chain[i]) || cert.NotAfter.Before(until) {
			return nil, nil, false
		}
		if i == 0 {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
	}
	if leaf.IsCA || leaf.Subject.CommonName != role.Role || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 || !postgresSignerMatches(role.Signer, leaf) {
		return nil, nil, false
	}
	verified, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, nil, false
	}
	for _, path := range verified {
		if len(path) != len(chain)+1 || path[len(chain)].NotAfter.Before(until) {
			continue
		}
		matched := true
		for i, der := range chain {
			if !bytes.Equal(path[i].Raw, der) {
				matched = false
				break
			}
		}
		if matched {
			return chain, leaf, true
		}
	}
	return nil, nil, false
}

// ChatDatabases binds an independently authenticated manifest to the supervisor's
// policy, chat and rooms credentials, in that order. The supervisor must supply
// explicit private trust pools and close revoked on loss of authority.
func ChatDatabases(m ReleaseManifest, roles [3]RoleCertificate, serverRoots, clientRoots *x509.CertPool, current func() bool, revoked <-chan struct{}) (dbs [3]Postgres, err error) {
	defer func() {
		if recover() != nil || err != nil {
			dbs, err = [3]Postgres{}, errPostgres
		}
	}()
	if m.Environment != "staging" || m.Role != "chat" || m.Origins.Validate(m.Environment) != nil ||
		!m.validDatabase() || m.From < 1 || m.Until > 253402300799 || m.Until <= m.From ||
		m.Until-m.From > 24*60*60 || current == nil || revoked == nil ||
		serverRoots == nil || clientRoots == nil || serverRoots == clientRoots ||
		len(serverRoots.Subjects()) == 0 || len(clientRoots.Subjects()) == 0 {
		return [3]Postgres{}, errPostgres
	}
	active := func() bool {
		select {
		case <-revoked:
			return false
		default:
		}
		now := time.Now().UTC().Unix()
		return now >= m.From && now < m.Until
	}
	if !active() || !current() || !active() {
		return [3]Postgres{}, errPostgres
	}
	address, err := netip.ParseAddr(m.DatabaseAddress)
	if err != nil {
		return [3]Postgres{}, errPostgres
	}
	roots := clientRoots.Clone()
	until := time.Unix(m.Until, 0).UTC()
	seenRoles := make(map[string]bool, len(roles))
	seenKeys := make(map[string]bool, len(roles))
	for i, role := range roles {
		if !postgresIdentifier.MatchString(role.Role) || seenRoles[role.Role] {
			return [3]Postgres{}, errPostgres
		}
		seenRoles[role.Role] = true
		chain, leaf, ok := roleCertificateChain(role, roots, time.Now().UTC(), until)
		if !ok || seenKeys[string(leaf.RawSubjectPublicKeyInfo)] {
			return [3]Postgres{}, errPostgres
		}
		seenKeys[string(leaf.RawSubjectPublicKeyInfo)] = true
		name, signer := role.Role, role.Signer
		live := func(ctx context.Context, environment, requested string) (ok bool) {
			defer func() {
				if recover() != nil {
					ok = false
				}
			}()
			if environment != m.Environment || requested != name || !chatContextLive(ctx) || !active() ||
				!current() || !chatContextLive(ctx) || !active() {
				return false
			}
			now := time.Now().UTC()
			return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
		}
		client := func(ctx context.Context) (cert tls.Certificate, err error) {
			defer func() {
				if recover() != nil {
					cert, err = tls.Certificate{}, errPostgres
				}
			}()
			if !live(ctx, m.Environment, name) || !postgresSignerMatches(signer, leaf) {
				return tls.Certificate{}, errPostgres
			}
			der := make([][]byte, len(chain))
			for j := range chain {
				der[j] = bytes.Clone(chain[j])
			}
			if !live(ctx, m.Environment, name) {
				return tls.Certificate{}, errPostgres
			}
			return tls.Certificate{Certificate: der, PrivateKey: signer}, nil
		}
		dbs[i] = Postgres{
			Environment: m.Environment,
			Role:        name,
			Database:    m.Database,
			ServerName:  m.DatabaseHost,
			Address:     address,
			Port:        m.DatabasePort,
			CA:          serverRoots.Clone(),
			Client:      client,
			Current:     live,
		}
	}
	if !active() || !current() || !active() {
		return [3]Postgres{}, errPostgres
	}
	return dbs, nil
}
