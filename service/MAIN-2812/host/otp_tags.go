package host

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"ultratel.local/chat/internal/identity"
)

func mintMailCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// The broker supplies independent, stable keys for mail and phone replay tags.
func otpTag(key []byte, fields ...string) ([]byte, error) {
	if len(key) < sha256.Size {
		return nil, identity.Unavailable
	}
	var nonzero byte
	for _, v := range key {
		nonzero |= v
	}
	if nonzero == 0 {
		return nil, identity.Unavailable
	}
	mac := hmac.New(sha256.New, key)
	var size [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		mac.Write(size[:])
		mac.Write([]byte(field))
	}
	return mac.Sum(nil), nil
}

func mailTag(key []byte, env string, b identity.Binding, code string) ([]byte, error) {
	if !originEnvironment.MatchString(env) || b.Channel != identity.Mail ||
		strings.TrimSpace(b.FlowID) == "" || strings.TrimSpace(b.ChallengeID) == "" ||
		strings.TrimSpace(b.Device) == "" || strings.TrimSpace(b.DestinationRef) == "" ||
		!sesCode.MatchString(code) {
		return nil, identity.Unavailable
	}
	switch b.Purpose {
	case identity.Login, identity.Signup, identity.Replace, identity.Email, identity.OpenPIN, identity.ErasePIN:
	default:
		return nil, identity.Unavailable
	}
	return otpTag(key, "ses-mail-otp-v1", env, b.FlowID, b.ChallengeID, b.Device,
		string(b.Purpose), string(b.Channel), b.DestinationRef, code)
}

func phoneReplayTag(key []byte, env, project, uid string, authTime int64) ([]byte, error) {
	if !originEnvironment.MatchString(env) || !googleProject.MatchString(project) ||
		uid == "" || !utf8.ValidString(uid) || utf8.RuneCountInString(uid) > 128 ||
		strings.TrimSpace(uid) != uid || strings.IndexFunc(uid, unicode.IsControl) >= 0 ||
		authTime <= 0 || authTime > 253402300799 {
		return nil, identity.Unavailable
	}
	return otpTag(key, "firebase-phone-replay-v1", env, project, uid, strconv.FormatInt(authTime, 10))
}
