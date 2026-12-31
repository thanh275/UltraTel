package host

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	inbox "ultratel.local/chat/m5inbox"
)

var errPrivateServices = errors.New("private services unavailable")

// RunPrivateServices runs independently provisioned services in the private
// supervisor process. The supervisor closes revoked on revocation.
func RunPrivateServices(ctx context.Context, owner OwnerProcess, metrics inbox.MetricHost, revoked <-chan struct{}) error {
	if ownerNil(ctx) || ctx.Done() == nil {
		return errPrivateServices
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	db := metrics.Owner.Service.DB
	if revoked == nil || owner.Origins.Validate(owner.Environment) != nil ||
		owner.Grant.Principal.Environment != owner.Environment ||
		owner.Grant.PublicOrigin != owner.Origins.API || owner.Grant.OwnerOrigin != owner.Origins.Owner ||
		metrics.Owner.Service.Environment != owner.Environment || metrics.Metadata.Environment != owner.Environment ||
		metrics.Owner.PublicOrigin != owner.Origins.API || metrics.Owner.Service.Origin != owner.Origins.Owner ||
		db == nil || metrics.Metadata.DB != db || db == owner.Grant.Store || db == owner.Grant.Registration {
		return errPrivateServices
	}
	select {
	case <-revoked:
		return errPrivateServices
	default:
	}

	signals, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	child, cancel := context.WithCancel(signals)
	defer cancel()
	done := make(chan struct{}, 2)
	go func() {
		RunOwner(child, owner)
		done <- struct{}{}
	}()
	go func() {
		RunMetrics(child, owner.Environment, owner.Origins, metrics)
		done <- struct{}{}
	}()

	remaining := 2
	select {
	case <-done:
		remaining--
	case <-revoked:
	case <-child.Done():
	}
	cancel()
	for ; remaining > 0; remaining-- {
		<-done
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errPrivateServices
}
