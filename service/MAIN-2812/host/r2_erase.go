package host

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"ultratel.local/chat/internal/storage"
)

func (g *r2Gateway) AbortUpload(environment, bucket, zone, object, upload string) (storage.Deletion, error) {
	return g.remove(environment, bucket, zone, "ABORT", object, "", upload)
}

func (g *r2Gateway) DeleteVersion(environment, bucket, zone, object, version, upload string) (storage.Deletion, error) {
	return g.remove(environment, bucket, zone, "DELETE", object, version, upload)
}

// For removal, the authority must attest a durable fence, all writes drained
// and a namespace that will never be reused. Release ends only the lease.
// The caller retains the durable fence on failure.
func (g *r2Gateway) remove(environment, bucket, zone, action, object, version, upload string) (storage.Deletion, error) {
	if g == nil || g.life == nil || g.life.Err() != nil || object == "" || upload == "" ||
		!((action == "ABORT" && version == "") || (action == "DELETE" && version != "")) {
		return storage.Deletion{}, errR2Part
	}
	config := g.config
	b := config.Binding
	if b.Environment != environment || b.Bucket != bucket || b.Zone != zone {
		return storage.Deletion{}, errR2Part
	}
	ctx, cancel := context.WithTimeout(g.life, 15*time.Minute)
	defer cancel()
	lease, err := g.lock(ctx, R2Request{
		Binding: b, Action: action, Object: object, Version: version, Upload: upload,
	})
	if err != nil {
		return storage.Deletion{}, errR2Part
	}
	defer lease.Release()
	layout := lease.Layout
	current := config.Current
	config.Current = func(ctx context.Context, binding storage.BucketBinding) bool {
		return g.life.Err() == nil && lease.Current() && current(ctx, binding) &&
			lease.Current() && g.life.Err() == nil
	}
	client, err := config.client(ctx)
	if !config.current(ctx) || err != nil || client == nil {
		return storage.Deletion{}, errR2Part
	}
	// Both actions erase only the sealed part objects allocated by the ledger.
	for i := range layout.Digests {
		key, _, _, _, err := layout.part(i + 1)
		if err != nil || !config.current(ctx) {
			return storage.Deletion{}, errR2Part
		}
		out, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(bucket), Key: aws.String(key),
		})
		if !config.current(ctx) || err != nil || out == nil {
			return storage.Deletion{}, errR2Part
		}
	}
	prefix := "new/" + environment + "/" + layout.Namespace + "/"
	if !config.current(ctx) {
		return storage.Deletion{}, errR2Part
	}
	objects, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket), Prefix: aws.String(prefix), MaxKeys: aws.Int32(1),
	})
	if !config.current(ctx) || err != nil || objects == nil ||
		objects.Name == nil || *objects.Name != bucket || objects.Prefix == nil || *objects.Prefix != prefix ||
		objects.IsTruncated == nil || *objects.IsTruncated || len(objects.Contents) != 0 || len(objects.CommonPrefixes) != 0 {
		return storage.Deletion{}, errR2Part
	}
	if !config.current(ctx) {
		return storage.Deletion{}, errR2Part
	}
	uploads, err := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
		Bucket: aws.String(bucket), Prefix: aws.String(prefix), MaxUploads: aws.Int32(1),
	})
	if !config.current(ctx) || err != nil || uploads == nil ||
		uploads.Bucket == nil || *uploads.Bucket != bucket || uploads.Prefix == nil || *uploads.Prefix != prefix ||
		uploads.IsTruncated == nil || *uploads.IsTruncated || len(uploads.Uploads) != 0 || len(uploads.CommonPrefixes) != 0 {
		return storage.Deletion{}, errR2Part
	}
	checked := time.Now()
	if !config.current(ctx) {
		return storage.Deletion{}, errR2Part
	}
	return storage.Deletion{
		Zone: zone, Object: object, Version: version, Upload: upload,
		Absent: true, MultipartClosed: true, Checked: checked,
	}, nil
}
