package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"ultratel.local/chat/internal/storage"
)

const r2MaxPartSize = 8 << 20

var (
	errR2Part = errors.New("private R2 part unavailable")
	r2Account = regexp.MustCompile(`^[0-9a-f]{32}$`)
	r2PartKey = regexp.MustCompile(`^[0-9a-f]{64}/([1-9][0-9]{0,3}|10000)$`)
)

// Current must attest the exact NEW isolated private bucket, environment,
// role and current fence against authoritative broker state.
type R2Config struct {
	Binding storage.BucketBinding
	Account string
	Current func(context.Context, storage.BucketBinding) bool
	Fetch   func(context.Context) (aws.Credentials, error)
}

func (r R2Config) current(ctx context.Context) bool {
	b := r.Binding
	if ctx == nil || r.Current == nil || r.Fetch == nil || !r2Account.MatchString(r.Account) ||
		!b.Live || !b.Private || !b.CiphertextOnly || !originEnvironment.MatchString(b.Environment) ||
		!originEnvironment.MatchString(b.Zone) || len(b.Bucket) < 3 || !originLabel.MatchString(b.Bucket) ||
		strings.HasPrefix(b.Bucket, "xn--") {
		return false
	}
	deadline, bounded := ctx.Deadline()
	return bounded && ctx.Err() == nil && time.Now().Before(deadline) &&
		r.Current(ctx, b) && ctx.Err() == nil && time.Now().Before(deadline)
}

func (r R2Config) validPart(key string, size int64) bool {
	part, ok := strings.CutPrefix(key, "new/"+r.Binding.Environment+"/")
	return ok && size >= 1 && size <= r2MaxPartSize && r2PartKey.MatchString(part)
}

func (r R2Config) client(ctx context.Context) (*s3.Client, error) {
	if !r.current(ctx) {
		return nil, errR2Part
	}
	authority := r.Account + ".r2.cloudflarestorage.com"
	httpClient, err := providerClient(authority, 30*time.Second)
	if err != nil {
		return nil, errR2Part
	}
	credentials, err := temporarySession(r.Fetch, r.current, time.Hour)
	if err != nil {
		return nil, errR2Part
	}
	client := s3.New(s3.Options{
		Region:                     "auto",
		BaseEndpoint:               aws.String("https://" + authority),
		Credentials:                credentials,
		HTTPClient:                 httpClient,
		UsePathStyle:               true,
		Retryer:                    aws.NopRetryer{},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	if !r.current(ctx) {
		return nil, errR2Part
	}
	return client, nil
}

func (r R2Config) putPart(ctx context.Context, key string, body []byte, expected [32]byte) error {
	size := int64(len(body))
	if !r.validPart(key, size) || !r.current(ctx) {
		return errR2Part
	}
	snapshot := bytes.Clone(body)
	digest := sha256.Sum256(snapshot)
	if !r.current(ctx) || digest != expected {
		return errR2Part
	}
	client, err := r.client(ctx)
	if err != nil || !r.current(ctx) {
		return errR2Part
	}
	out, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(r.Binding.Bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(snapshot),
		ContentLength: aws.Int64(size),
		ContentType:   aws.String("application/octet-stream"),
		IfNoneMatch:   aws.String("*"),
	})
	if !r.current(ctx) || err != nil || out == nil {
		return errR2Part
	}
	return nil
}

func (r R2Config) getPart(ctx context.Context, key string, size int64, expected [32]byte) ([]byte, error) {
	if !r.validPart(key, size) || !r.current(ctx) {
		return nil, errR2Part
	}
	client, err := r.client(ctx)
	if err != nil || !r.current(ctx) {
		return nil, errR2Part
	}
	out, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(r.Binding.Bucket),
		Key:    aws.String(key),
	})
	current := r.current(ctx)
	if out == nil || out.Body == nil {
		return nil, errR2Part
	}
	if !current || err != nil || out.ContentLength == nil || *out.ContentLength != size || !r.current(ctx) {
		_ = out.Body.Close()
		return nil, errR2Part
	}
	body, readErr := io.ReadAll(io.LimitReader(out.Body, size+1))
	closeErr := out.Body.Close()
	if !r.current(ctx) || readErr != nil || closeErr != nil || int64(len(body)) != size {
		return nil, errR2Part
	}
	digest := sha256.Sum256(body)
	if !r.current(ctx) || digest != expected {
		return nil, errR2Part
	}
	return body, nil
}
