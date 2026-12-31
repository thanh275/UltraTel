package m3flow

import (
	"context"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	s "ultratel.local/chat/internal/storage"
)

// CollectionJob runs a single approved cleanup. Take atomically consumes the
// job ID in the supplied environment and returns its canonical object.
// Bucket and Index must be provisioned to the trusted run context and each
// independently recheck cancellation, revocation and leases at every action.
// Index must retain the durable fence on failure and commit absence only on
// successful RecordAbsent.
type CollectionJob struct {
	Environment string
	Approved    map[string]s.BucketConfig
	Bucket      s.PrivateBucketAdapter
	Index       PrivateCollectionIndex
	Take        func(context.Context, string, string) (s.Object, error)
}

func collectionJobError(err error) error {
	switch err {
	case nil, c.Invalid, c.Denied, c.Stale, c.Unavailable:
		return err
	default:
		return c.Unavailable
	}
}

type collectionJobIndex struct {
	ctx    context.Context
	index  PrivateCollectionIndex
	target s.Object
}

func (i collectionJobIndex) matches(o s.Object) bool {
	return o.ID == i.target.ID && o.Zone == i.target.Zone &&
		o.Version == i.target.Version && o.Upload == i.target.Upload
}

func (i collectionJobIndex) LockAndCensus(id string) (s.Object, s.Census, error) {
	if id != i.target.ID || i.ctx.Err() != nil {
		return s.Object{}, s.Census{}, c.Stale
	}
	o, census, err := i.index.LockAndCensus(id)
	if err != nil || i.ctx.Err() != nil || !i.matches(o) ||
		census.Zone != o.Zone || census.Object != o.ID || census.Version != o.Version || census.Upload != o.Upload {
		return s.Object{}, s.Census{}, c.Stale
	}
	return o, census, nil
}

func (i collectionJobIndex) MarkFenced(o s.Object) error {
	if !i.matches(o) || i.ctx.Err() != nil {
		return c.Stale
	}
	err := i.index.MarkFenced(o)
	if i.ctx.Err() != nil {
		return c.Stale
	}
	return collectionJobError(err)
}

func (i collectionJobIndex) RecordAbsent(o s.Object, d s.Deletion) error {
	if !i.matches(o) || d.Zone != o.Zone || d.Object != o.ID ||
		d.Version != o.Version || d.Upload != o.Upload || i.ctx.Err() != nil {
		return c.Stale
	}
	return collectionJobError(i.index.RecordAbsent(o, d))
}

type collectionJobBucket struct {
	s.PrivateBucketAdapter
	ctx context.Context
}

func (b collectionJobBucket) Binding(env, bucket, zone string) (s.BucketBinding, error) {
	if b.ctx.Err() != nil {
		return s.BucketBinding{}, c.Denied
	}
	binding, err := b.PrivateBucketAdapter.Binding(env, bucket, zone)
	if err != nil || b.ctx.Err() != nil {
		return s.BucketBinding{}, c.Denied
	}
	return binding, nil
}

func (b collectionJobBucket) DeleteVersion(env, bucket, zone, object, version, upload string) (s.Deletion, error) {
	if b.ctx.Err() != nil {
		return s.Deletion{}, c.Stale
	}
	d, err := b.PrivateBucketAdapter.DeleteVersion(env, bucket, zone, object, version, upload)
	if err != nil || b.ctx.Err() != nil {
		return s.Deletion{}, c.Stale
	}
	return d, nil
}

func (b collectionJobBucket) AbortUpload(env, bucket, zone, object, upload string) (s.Deletion, error) {
	if b.ctx.Err() != nil {
		return s.Deletion{}, c.Stale
	}
	d, err := b.PrivateBucketAdapter.AbortUpload(env, bucket, zone, object, upload)
	if err != nil || b.ctx.Err() != nil {
		return s.Deletion{}, c.Stale
	}
	return d, nil
}

func (j CollectionJob) Run(ctx context.Context, jobID string) error {
	if nilObjectDependency(ctx) || ctx.Done() == nil || jobID == "" || strings.TrimSpace(jobID) != jobID ||
		j.Environment == "" || strings.TrimSpace(j.Environment) != j.Environment {
		return c.Invalid
	}
	if nilObjectDependency(j.Bucket) || nilObjectDependency(j.Index) || nilObjectDependency(j.Take) {
		return c.Unavailable
	}
	if ctx.Err() != nil {
		return c.Stale
	}
	approved := make(map[string]s.BucketConfig, len(j.Approved))
	for env, cfg := range j.Approved {
		approved[env] = cfg
	}
	bucket := collectionJobBucket{PrivateBucketAdapter: j.Bucket, ctx: ctx}
	if _, err := s.NewPrivateGateway(j.Environment, approved, bucket); err != nil {
		return collectionJobError(err)
	}
	if ctx.Err() != nil {
		return c.Stale
	}
	target, err := j.Take(ctx, jobID, j.Environment)
	if err != nil {
		return collectionJobError(err)
	}
	if ctx.Err() != nil || target.Zone != approved[j.Environment].Zone ||
		target.ID == "" || strings.TrimSpace(target.ID) != target.ID ||
		target.Upload == "" || strings.TrimSpace(target.Upload) != target.Upload ||
		strings.TrimSpace(target.Version) != target.Version {
		return c.Stale
	}
	index := collectionJobIndex{ctx: ctx, index: j.Index, target: target}
	return collectionJobError(CollectPrivate(j.Environment, approved, bucket, index, target.ID))
}
