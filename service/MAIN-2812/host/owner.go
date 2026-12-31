package host

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"reflect"
	"strconv"

	"ultratel.local/chat/internal/admin"
	r "ultratel.local/chat/m5runtime"
)

var errOwnerUnavailable = errors.New("owner unavailable")

// OwnerProcess is provisioned exclusively by the trusted private supervisor.
// Read must consult the independent grant authority.
type OwnerProcess struct {
	Environment string
	Origins     Origins
	Grant       r.OwnerGrant
	Read        func(context.Context) (r.OwnerGrant, error)
	Observe     r.ObserveMac
	Consume     r.ConsumeMFA
	Directory   r.PhoneDirectory
	Fences      admin.Fences
	Addr        string
	Key         tls.Certificate
	MacCA       *x509.CertPool
	Assets      fs.FS
}

func ownerNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return x.IsNil()
	}
	return false
}

func validOwnerAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || (host != "127.0.0.1" && host != "::1") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1024 && n <= 65535 &&
		addr == net.JoinHostPort(host, strconv.Itoa(n))
}

// RunOwner serves one private lifetime. The trusted supervisor must cancel
// ctx immediately on revocation and supply a fresh, dedicated Mac CA pool.
func RunOwner(ctx context.Context, p OwnerProcess) error {
	if ownerNil(ctx) || ctx.Done() == nil || ctx.Err() != nil ||
		p.Origins.Validate(p.Environment) != nil ||
		p.Grant.Principal.Environment != p.Environment ||
		p.Grant.OwnerOrigin != p.Origins.Owner || p.Grant.PublicOrigin != p.Origins.API ||
		!validOwnerAddr(p.Addr) || p.Read == nil || p.Observe == nil || p.Consume == nil ||
		ownerNil(p.Directory) || ownerNil(p.Fences) || ownerNil(p.Assets) ||
		ownerNil(p.Key.PrivateKey) || len(p.Key.Certificate) == 0 ||
		p.MacCA == nil || len(p.MacCA.Subjects()) == 0 {
		return errOwnerUnavailable
	}
	if err := r.RunOwnerSupervisor(ctx, p.Grant, p.Read, p.Observe, p.Consume,
		p.Directory, p.Fences, p.Addr, p.Key, p.MacCA.Clone(), p.Assets); err != nil {
		return errOwnerUnavailable
	}
	return nil
}
