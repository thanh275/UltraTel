package host

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"
)

var wakeMessageName = regexp.MustCompile(`^projects/ultratel-app/messages/([A-Za-z0-9_:%.-]+)$`)

// sendWake targets only the registered FID supplied by the ticket's trusted authority.
func sendWake(ctx context.Context, g GoogleSession, env, platform, registration string, current func() bool) (accepted, unregistered bool) {
	if ctx == nil || current == nil || g.Current == nil || g.Issue == nil ||
		g.Project != "ultratel-app" || g.Environment != env || !originEnvironment.MatchString(env) ||
		len(registration) == 0 || len(registration) > 4096 {
		return false, false
	}
	for i := 0; i < len(registration); i++ {
		if registration[i] < 0x21 || registration[i] > 0x7e || registration[i] == ',' {
			return false, false
		}
	}
	message := map[string]any{
		"fid":  registration,
		"data": map[string]string{"ultratel": "wake"},
	}
	switch platform {
	case "AN", "TA":
		message["android"] = map[string]string{
			"priority":                "NORMAL",
			"ttl":                     "0s",
			"restricted_package_name": "app.ultratel.client",
		}
	case "IP", "PA":
		message["apns"] = map[string]any{
			"headers": map[string]string{
				"apns-push-type":  "background",
				"apns-priority":   "5",
				"apns-expiration": "0",
				"apns-topic":      "app.ultratel.client",
			},
			"payload": map[string]any{"aps": map[string]int{"content-available": 1}},
		}
	default:
		return false, false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok {
		return false, false
	}
	live := func() bool {
		return ctx.Err() == nil && time.Now().Before(deadline)
	}
	valid := func() bool {
		return live() && current() && live() && g.Current(ctx, env, g.Project, "device-wake") && live()
	}
	body, err := json.Marshal(map[string]any{"message": message})
	if err != nil || !valid() {
		return false, false
	}
	client, err := providerClient("fcm.googleapis.com", 5*time.Second)
	if err != nil || client == nil || client.Transport == nil {
		return false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://fcm.googleapis.com/v1/projects/ultratel-app/messages:send", bytes.NewReader(body))
	if err != nil || !valid() {
		return false, false
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	token, err := g.token(ctx, env, "device-wake")
	if err != nil || token == nil || !valid() {
		return false, false
	}
	client.Transport = &oauth2.Transport{Source: oauth2.StaticTokenSource(token), Base: client.Transport}
	resp, err := client.Do(req)
	if err != nil || resp == nil || resp.Body == nil {
		return false, false
	}
	defer func() {
		if resp.Body.Close() != nil || !valid() {
			accepted, unregistered = false, false
		}
	}()
	if !valid() || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound) || resp.ContentLength > 8192 {
		return false, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(data) > 8192 || !valid() || !utf8.Valid(data) || !json.Valid(data) {
		return false, false
	}
	root := wakeObject(data)
	if len(root) != 1 {
		return false, false
	}
	if resp.StatusCode == http.StatusOK {
		var name string
		if json.Unmarshal(root["name"], &name) != nil {
			return false, false
		}
		match := wakeMessageName.FindStringSubmatch(name)
		return match != nil && match[1] != "." && match[1] != "..", false
	}
	failure := wakeObject(root["error"])
	if message, present := failure["message"]; present {
		var description string
		if len(message) == 0 || message[0] != '"' || json.Unmarshal(message, &description) != nil {
			return false, false
		}
		delete(failure, "message")
	}
	var status string
	var details []json.RawMessage
	if len(failure) != 3 || string(failure["code"]) != "404" ||
		json.Unmarshal(failure["status"], &status) != nil || status != "NOT_FOUND" ||
		json.Unmarshal(failure["details"], &details) != nil || len(details) != 1 {
		return false, false
	}
	detail := wakeObject(details[0])
	var kind, code string
	if len(detail) != 2 || json.Unmarshal(detail["@type"], &kind) != nil ||
		kind != "type.googleapis.com/google.firebase.fcm.v1.FcmError" ||
		json.Unmarshal(detail["errorCode"], &code) != nil || code != "UNREGISTERED" {
		return false, false
	}
	return false, true
}

func wakeObject(data []byte) map[string]json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil
		}
		if _, exists := fields[name]; exists {
			return nil
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return nil
		}
		fields[name] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil
	}
	return fields
}
