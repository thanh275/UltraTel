package m3flow

import (
	"net/http"
	"regexp"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
)

type PrivateRoutes struct {
	Devices         DeviceRows
	Preferences     ProfileReadRows
	Privacy         PrivacyRows
	Inbox           InboxRows
	Thread          ThreadSnapshot
	Flags           OpenFlags
	Official        OfficialRows
	Copies          CopyRows
	Clear           OpenClear
	History         HistoryRows
	Groups          GroupPorts
	Preview         GroupSnapshot
	Usage           UsageSnapshot
	EditProfileLoad EditProfileLoad
	EditProfileSave EditProfileSave
}

// Configured checks provider existence only. It performs no network calls
// and proves neither authority nor readiness.
func (p PrivateRoutes) Configured() bool {
	return !nilObjectDependency(p.Devices) && !nilObjectDependency(p.Copies) &&
		p.EditProfileLoad != nil && p.EditProfileSave != nil &&
		p.Preferences.Resolve != nil && p.Preferences.Snapshot != nil &&
		p.Preferences.Settings != nil && p.Preferences.Save != nil &&
		p.Privacy.Resolve != nil && p.Privacy.Load != nil && p.Privacy.Save != nil &&
		p.Inbox.Load != nil && p.Inbox.Resolve != nil && p.Inbox.Stage != nil &&
		p.Thread != nil && p.Flags != nil && p.Clear != nil &&
		p.Official.Load != nil && p.Official.Project != nil &&
		(p.History.Thread != nil || p.History.SQLThread != nil) && p.History.Catalog != nil &&
		p.History.Resolve != nil && p.History.Stage != nil &&
		p.Groups.CreateID != nil && p.Groups.Open != nil &&
		p.Preview != nil && p.Usage != nil
}

var privateRouteID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

var privateOperations = map[string]string{
	"PATCH /v1/profile":                   "updateProfile",
	"PUT /v1/profile/settings":            "saveSettings",
	"PUT /v1/profile/privacy":             "setPrivacy",
	"GET /v1/profile/{id}":                "viewProfile",
	"GET /v1/alerts/official":             "officialFeed",
	"GET /v1/conversations":               "loadInbox",
	"PATCH /v1/conversations/{id}":        "setFlags",
	"GET /v1/conversations/{id}":          "chatHeader",
	"GET /v1/conversations/{id}/preview":  "peekConversation",
	"POST /v1/messages/{id}/copies":       "copyMessage",
	"POST /v1/conversations/{id}/clear":   "clearHistory",
	"GET /v1/conversations/{id}/messages": "pageHistory",
	"GET /v1/sync/history":                "searchHistory",
	"POST /v1/groups/create":              "createGroup",
	"POST /v1/groups/preview":             "previewGroup",
	"POST /v1/groups/join":                "joinGroup",
	"POST /v1/groups/change":              "groupAction",
	"POST /v1/quota/usage":                "quotaUsage",
	"GET /v1/devices":                     "listDevices",
	"POST /v1/devices/{id}/actions":       "deviceAction",
	"POST /v1/messages/{id}/remove":       "removeMessage",
}

func matchPrivateOperation(method, path string) string {
	for route, operation := range privateOperations {
		verb, template, ok := strings.Cut(route, " ")
		if !ok || method != verb {
			continue
		}
		prefix, suffix, dynamic := strings.Cut(template, "{id}")
		if !dynamic {
			if path == template {
				return operation
			}
			continue
		}
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok {
			continue
		}
		id, ok := strings.CutSuffix(rest, suffix)
		if ok && privateRouteID.MatchString(id) {
			return operation
		}
	}
	return ""
}

func (api M2API) TryPrivate(w http.ResponseWriter, r *http.Request, p PrivateRoutes) bool {
	if r == nil || r.URL == nil {
		return false
	}
	op := matchPrivateOperation(r.Method, r.URL.Path)
	if op == "" {
		return false
	}
	if nilObjectDependency(w) {
		return true
	}
	if r.URL.RawPath != "" {
		privateRouteMiss(w)
		return true
	}
	if nilObjectDependency(api.Authority) || api.DB == nil || r.Context().Err() != nil {
		privateReply(w, r, nil, c.Unavailable)
		return true
	}
	if r.TLS == nil || (r.Body != nil && nilObjectDependency(r.Body)) {
		privateReply(w, r, nil, c.Invalid)
		return true
	}
	for name := range r.Header {
		switch strings.ToLower(name) {
		case "x-call-leg", "x-ring-proof", "x-admin-intent", "proxy-authorization", "x-flow-proof", "x-operation-proof":
			privateReply(w, r, nil, c.Invalid)
			return true
		}
	}
	switch op {
	case "listDevices", "deviceAction":
		api.ServeDevices(w, r, p.Devices)
	case "updateProfile":
		api.ServeProfilePatch(w, r, p.EditProfileLoad, p.EditProfileSave)
	case "viewProfile", "saveSettings":
		api.ServePreferences(w, r, p.Preferences)
	case "setPrivacy":
		api.ServePrivacy(w, r, p.Privacy)
	case "loadInbox", "peekConversation":
		api.ServeInbox(w, r, p.Inbox)
	case "chatHeader", "setFlags":
		api.ServeConversation(w, r, p.Thread, p.Flags)
	case "officialFeed":
		api.ServeOfficial(w, r, p.Official)
	case "copyMessage":
		api.ServeCopy(w, r, p.Copies)
	case "removeMessage":
		api.ServeRemoval(w, r)
	case "clearHistory":
		api.ServeClear(w, r, p.Clear)
	case "pageHistory", "searchHistory":
		api.ServeHistory(w, r, p.History)
	case "createGroup", "previewGroup", "joinGroup", "groupAction":
		api.ServeGroups(w, r, p.Groups, p.Preview)
	case "quotaUsage":
		api.ServeUsage(w, r, p.Usage)
	default:
		privateRouteMiss(w)
	}
	return true
}
