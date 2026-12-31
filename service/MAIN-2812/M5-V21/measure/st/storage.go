// Package st measures physical ciphertext bytes in the complete committed
// object inventory. This is neither user quota nor a provider billing total.
package st

import (
	"context"
	"time"
	"ultratel.local/chat/internal/metricwire"
	"ultratel.local/chat/internal/storage"
	"ultratel.local/chat/m5measure"
)

type inventory struct{ zone, id, version string }

// Require strictly increasing (object,version) for the bound zone. The source
// must reconcile provider inventory before declaring Complete. An upload hold
// is not a committed object. Fencing alone does not release physical space.
func (b *inventory) size(_ time.Time, x storage.Object) (int64, error) {
	if x.Zone != b.zone || x.ID == "" || x.Version == "" || x.ID < b.id || x.ID == b.id && x.Version <= b.version {
		return 0, measure.Unavailable
	}
	b.id, b.version = x.ID, x.Version
	if x.Deleted {
		if !x.Fenced || x.Ready {
			return 0, measure.Unavailable
		}
		return 0, nil
	}
	if !x.Ready || x.Plain < 1 || x.Plain > storage.MaxFile || x.Cipher <= x.Plain {
		return 0, measure.Unavailable
	}
	return x.Cipher, nil
}

func Publish(ctx context.Context, pin metricwire.Pin, limit int64, open measure.Open[storage.Object], sign metricwire.Sign, submit measure.Submit) error {
	if pin.Name != "storage" || open == nil {
		return measure.Unavailable
	}
	read := func(ctx context.Context) (metricwire.Observation, error) {
		b := inventory{zone: pin.Environment}
		return measure.Sum(ctx, pin, limit, open, b.size)
	}
	return measure.Send(ctx, pin, read, sign, submit)
}
