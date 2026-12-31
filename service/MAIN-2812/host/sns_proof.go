package host

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	snsTopicARN = regexp.MustCompile(`^arn:aws:sns:ap-southeast-1:[0-9]{12}:[A-Za-z0-9_-]{1,256}(\.fifo)?$`)
	snsCertURL  = regexp.MustCompile(`^https://sns\.ap-southeast-1\.amazonaws\.com/SimpleNotificationService-[A-Za-z0-9]+\.pem$`)
	snsUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	snsTime     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// verifiedSNS requires a trusted internal caller to independently authenticate
// the exact topic ARN and verify the signing leaf's chain, host, issuer, status
// and fresh pin for certURL. It never fetches certificates or other network data.
// The caller must enforce durable deduplication before processing the message.
func verifiedSNS(payload []byte, topic, certURL string, certDER []byte) (message []byte, id string, published time.Time, err error) {
	if len(payload) == 0 || len(payload) > 384<<10 || !utf8.Valid(payload) ||
		len(certDER) == 0 || len(certDER) > 64<<10 || !snsTopicARN.MatchString(topic) ||
		len(topic)-strings.LastIndexByte(topic, ':')-1 > 256 || !snsCertURL.MatchString(certURL) {
		return nil, "", time.Time{}, errChatUnavailable
	}
	fields := wakeObject(payload)
	keys := []string{"Message", "MessageId", "Timestamp", "TopicArn", "Type", "SignatureVersion", "SigningCertURL", "Signature"}
	_, subject := fields["Subject"]
	if subject {
		keys = append(keys, "Subject")
	}
	values := make(map[string]string, len(keys))
	for _, key := range keys {
		var value string
		if json.Unmarshal(fields[key], &value) != nil || value == "" {
			return nil, "", time.Time{}, errChatUnavailable
		}
		if key != "Message" {
			for _, r := range value {
				if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
					return nil, "", time.Time{}, errChatUnavailable
				}
			}
		}
		values[key] = value
	}
	if values["Type"] != "Notification" || values["SignatureVersion"] != "2" ||
		values["TopicArn"] != topic || values["SigningCertURL"] != certURL ||
		len(values["Message"]) > 256<<10 || !snsUUID.MatchString(values["MessageId"]) ||
		!snsTime.MatchString(values["Timestamp"]) {
		return nil, "", time.Time{}, errChatUnavailable
	}
	published, err = time.Parse(time.RFC3339Nano, values["Timestamp"])
	now := time.Now()
	if err != nil || published.After(now) {
		return nil, "", time.Time{}, errChatUnavailable
	}
	cert, err := x509.ParseCertificate(append([]byte(nil), certDER...))
	if err != nil || cert.IsCA || now.Before(cert.NotBefore) || now.After(cert.NotAfter) ||
		published.Before(cert.NotBefore) || published.After(cert.NotAfter) {
		return nil, "", time.Time{}, errChatUnavailable
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 {
		return nil, "", time.Time{}, errChatUnavailable
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(values["Signature"])
	if err != nil || len(signature) != pub.Size() {
		return nil, "", time.Time{}, errChatUnavailable
	}
	var canonical bytes.Buffer
	for _, key := range []string{"Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"} {
		if key == "Subject" && !subject {
			continue
		}
		canonical.WriteString(key)
		canonical.WriteByte('\n')
		canonical.WriteString(values[key])
		canonical.WriteByte('\n')
	}
	if cert.CheckSignature(x509.SHA256WithRSA, canonical.Bytes(), signature) != nil {
		return nil, "", time.Time{}, errChatUnavailable
	}
	return []byte(values["Message"]), values["MessageId"], published, nil
}
