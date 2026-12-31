package m3flow

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	c "ultratel.local/chat/internal/chatcore"
	md "ultratel.local/chat/internal/media"
	"ultratel.local/chat/internal/storage"
)

type objectReadAuthority struct {
	M2Authority
	ObjectReader
}

type boundObjectReader struct {
	rows        ObjectReadRows
	gateway     *storage.PrivateGateway
	authority   M2Authority
	environment string
}

var (
	_ M2Authority = objectReadAuthority{}
	_ ObjectReader = objectReadAuthority{}
	_ ObjectReader = boundObjectReader{}
)

func nilObjectDependency(value any) bool {
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// WithObjectReads binds transaction-local authorization and private ciphertext reads.
func WithObjectReads(api M2API, gateway *storage.PrivateGateway, zone string, lock LockReadDomain) (M2API, error) {
	if api.DB == nil || nilObjectDependency(api.Authority) || gateway == nil || lock == nil {
		return M2API{}, c.Invalid
	}
	if _, exists := api.Authority.(ObjectReader); exists {
		return M2API{}, c.Invalid
	}
	environment := api.Authority.Environment()
	if !gateway.BoundFor(environment, zone) || api.Authority.Environment() != environment {
		return M2API{}, c.Denied
	}
	reader := boundObjectReader{
		rows:        ObjectReadRows{Zone: zone, Lock: lock},
		gateway:     gateway,
		authority:   api.Authority,
		environment: environment,
	}
	api.Authority = objectReadAuthority{M2Authority: api.Authority, ObjectReader: reader}
	return api, nil
}

func (r boundObjectReader) ResolveRead(ctx context.Context, tx *sql.Tx, a c.Actor, room, ref string) (md.Row, md.Context, storage.Grant, error) {
	if nilObjectDependency(ctx) || ctx.Err() != nil || tx == nil || nilObjectDependency(r.authority) {
		return md.Row{}, md.Context{}, storage.Grant{}, c.Unavailable
	}
	if r.authority.Environment() != r.environment {
		return md.Row{}, md.Context{}, storage.Grant{}, c.Denied
	}
	row, state, grant, err := r.rows.ResolveRead(ctx, tx, a, room, ref)
	if err != nil {
		return md.Row{}, md.Context{}, storage.Grant{}, err
	}
	if r.authority.Environment() != r.environment || ctx.Err() != nil {
		return md.Row{}, md.Context{}, storage.Grant{}, c.Denied
	}
	return row, state, grant, nil
}

func (r boundObjectReader) liveBinding(ctx context.Context, zone string) bool {
	if nilObjectDependency(ctx) || ctx.Err() != nil || zone != r.rows.Zone ||
		nilObjectDependency(r.authority) || r.authority.Environment() != r.environment {
		return false
	}
	deadline, ok := ctx.Deadline()
	return ok && time.Now().Before(deadline) && r.gateway.BoundFor(r.environment, zone) &&
		r.authority.Environment() == r.environment && ctx.Err() == nil && time.Now().Before(deadline)
}

func (r boundObjectReader) FetchSealed(ctx context.Context, zone, object, version string, offset int64, dst []byte) (int, error) {
	clear(dst)
	if !r.liveBinding(ctx, zone) {
		return 0, c.Denied
	}
	n, err := r.gateway.FetchSealed(ctx, zone, object, version, offset, dst)
	if err != nil || n != len(dst) || !r.liveBinding(ctx, zone) {
		clear(dst)
		return 0, c.Denied
	}
	return n, nil
}
