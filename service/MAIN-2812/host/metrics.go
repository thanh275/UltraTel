package host

import (
	"context"
	"errors"

	inbox "ultratel.local/chat/m5inbox"
)

var errMetrics = errors.New("metrics unavailable")

func RunMetrics(ctx context.Context, environment string, origins Origins, provision inbox.MetricHost) error {
	if ctx == nil || ctx.Done() == nil {
		return errMetrics
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if origins.Validate(environment) != nil || provision.Owner.PublicOrigin != origins.API ||
		provision.Owner.Service.Origin != origins.Owner || provision.Owner.Service.Environment != environment ||
		provision.Metadata.Environment != environment {
		return errMetrics
	}
	seen := map[<-chan struct{}]bool{ctx.Done(): true}
	for _, session := range provision.Sessions {
		if session.Done == nil || seen[session.Done] {
			return errMetrics
		}
		seen[session.Done] = true
	}
	for _, grant := range provision.Grants {
		if grant.Pin.Environment != environment || grant.Done == nil || seen[grant.Done] {
			return errMetrics
		}
		select {
		case <-grant.Done:
			return errMetrics
		default:
		}
		seen[grant.Done] = true
	}
	host, err := inbox.NewMetricHost(provision)
	if err != nil {
		return errMetrics
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = host.Run(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		return errMetrics
	}
	return err
}
