package host

import (
	"context"
	"maps"
	"time"

	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/storage"
)

// FileProvision must attest a fresh isolated private bucket and supply leases
// scoped to the authorized role, binding and exact request.
type FileProvision struct {
	Config   R2Config
	Approved map[string]storage.BucketConfig
	Acquire  R2Acquire
}

func (p FileProvision) open(ctx context.Context, environment string, live func() bool, cleanup bool) (*FileService, error) {
	cfg := p.Config
	b := cfg.Binding
	if !chatContextLive(ctx) || !originEnvironment.MatchString(environment) ||
		b.Environment != environment || live == nil || cfg.Current == nil || cfg.Fetch == nil || p.Acquire == nil {
		return nil, errLaunch
	}
	approved := maps.Clone(p.Approved)
	entry, ok := approved[environment]
	if !ok || entry.Bucket != b.Bucket || entry.Zone != b.Zone {
		return nil, errLaunch
	}
	active := func() bool {
		return chatContextLive(ctx) && live() && chatContextLive(ctx)
	}
	current := cfg.Current
	cfg.Current = func(call context.Context, binding storage.BucketBinding) bool {
		return binding == b && chatContextLive(call) && active() && chatContextLive(call) &&
			current(call, binding) && chatContextLive(call) && active() && chatContextLive(call)
	}
	acquire := func(call context.Context, req R2Request) (R2Lease, error) {
		switch req.Action {
		case "GET", "PUT", "VERIFY", "INVENTORY", "READ":
			if cleanup {
				return R2Lease{}, errLaunch
			}
		case "ABORT", "DELETE":
			if !cleanup {
				return R2Lease{}, errLaunch
			}
		default:
			return R2Lease{}, errLaunch
		}
		if req.Binding != b || !chatContextLive(call) || !cfg.current(call) {
			return R2Lease{}, errLaunch
		}
		lease, err := p.Acquire(call, req)
		transferred := false
		defer func() {
			if !transferred && lease.Release != nil {
				lease.Release()
			}
		}()
		if err != nil || lease.Release == nil || lease.Current == nil ||
			lease.Layout.Binding != b || lease.Layout.Fenced != cleanup || !cfg.current(call) {
			return R2Lease{}, errLaunch
		}
		leaseCurrent := lease.Current
		lease.Current = func() bool {
			return cfg.current(call) && leaseCurrent() && cfg.current(call)
		}
		transferred = true
		return lease, nil
	}
	if !active() {
		return nil, errLaunch
	}
	s, err := NewFileService(ctx, cfg, approved, acquire)
	if err != nil || s == nil || !active() {
		return nil, errLaunch
	}
	return s, nil
}

// CollectionDeployment supplies one approved job. The provider must bind Index
// to this exact job and environment and atomically recheck fresh authority,
// cancellation and leases during each effect. Take consumes the job once.
type CollectionDeployment struct {
	Environment, JobID string
	Until              time.Time
	Files              FileProvision
	Index              m3flow.PrivateCollectionIndex
	Take               func(context.Context, string, string) (storage.Object, error)
	Current            func(context.Context, string, string) bool
}

type launchCollectionIndex struct {
	index   m3flow.PrivateCollectionIndex
	current func() bool
}

func (i launchCollectionIndex) LockAndCensus(id string) (storage.Object, storage.Census, error) {
	if !i.current() {
		return storage.Object{}, storage.Census{}, errLaunch
	}
	o, census, err := i.index.LockAndCensus(id)
	if err != nil || !i.current() {
		return storage.Object{}, storage.Census{}, errLaunch
	}
	return o, census, nil
}

func (i launchCollectionIndex) MarkFenced(o storage.Object) error {
	if !i.current() || i.index.MarkFenced(o) != nil || !i.current() {
		return errLaunch
	}
	return nil
}

func (i launchCollectionIndex) RecordAbsent(o storage.Object, deletion storage.Deletion) error {
	if !i.current() || i.index.RecordAbsent(o, deletion) != nil || !i.current() {
		return errLaunch
	}
	return nil
}

func (d CollectionDeployment) run(ctx context.Context, env string, live func() bool) error {
	if !chatContextLive(ctx) || !originEnvironment.MatchString(env) || d.Environment != env ||
		!otpBudgetID.MatchString(d.JobID) || !time.Now().Before(d.Until) || live == nil ||
		ownerNil(d.Index) || d.Take == nil || d.Current == nil {
		return errLaunch
	}
	life, cancel := context.WithDeadline(ctx, d.Until)
	defer cancel()
	current := func() bool {
		return chatContextLive(life) && live() && chatContextLive(life) &&
			d.Current(life, env, d.JobID) && chatContextLive(life) && live() && chatContextLive(life)
	}
	if !current() {
		return errLaunch
	}
	s, err := d.Files.open(life, env, current, true)
	if err != nil || !current() {
		return errLaunch
	}
	job := m3flow.CollectionJob{
		Environment: env,
		Approved:    s.approved,
		Bucket:      s.adapter,
		Index:       launchCollectionIndex{index: d.Index, current: current},
		Take: func(call context.Context, id, environment string) (storage.Object, error) {
			if call != life || id != d.JobID || environment != env || !current() {
				return storage.Object{}, errLaunch
			}
			o, err := d.Take(call, id, environment)
			if err != nil || !current() {
				return storage.Object{}, errLaunch
			}
			return o, nil
		},
	}
	if job.Run(life, d.JobID) != nil || !current() {
		return errLaunch
	}
	return nil
}
