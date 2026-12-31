package m3flow

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
)

func deviceHTTPError(w http.ResponseWriter, err error) {
	status, body := http.StatusServiceUnavailable, `{"error":"unavailable"}`
	switch err {
	case c.Invalid:
		status, body = http.StatusUnprocessableEntity, `{"error":"invalid"}`
	case c.Stale:
		status, body = http.StatusConflict, `{"error":"stale"}`
	case c.Denied:
		status, body = http.StatusForbidden, `{"error":"denied"}`
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func marshalDeviceResponse(value map[string]any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(data) > 1<<20 {
		return nil, c.Unavailable
	}
	return data, nil
}

func (api M2API) listDevicesHTTP(ctx context.Context, ticket devices.Ticket, rows DeviceRows) ([]byte, error) {
	if nilDeviceInput(ctx) || ctx.Err() != nil || api.DB == nil || nilDeviceInput(api.Authority) || nilDeviceInput(rows) {
		return nil, c.Unavailable
	}
	tx, err := api.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, c.Unavailable
	}
	defer tx.Rollback()
	actor, err := api.lockDeviceActor(ctx, tx, ticket, rows)
	if err != nil {
		return nil, err
	}
	items, err := actor.Registry.List(ticket, actor.At, false)
	if err != nil {
		return nil, deviceActionError(err)
	}
	value, err := encodeDeviceList(items)
	if err != nil {
		return nil, err
	}
	data, err := marshalDeviceResponse(value)
	if err != nil {
		return nil, err
	}
	fresh, err := api.lockDeviceActor(ctx, tx, ticket, rows)
	if err != nil {
		return nil, err
	}
	if fresh.At.Before(actor.At) {
		return nil, c.Denied
	}
	current, err := fresh.Registry.List(ticket, fresh.At, false)
	if err != nil {
		return nil, deviceActionError(err)
	}
	if !reflect.DeepEqual(items, current) {
		return nil, c.Stale
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return nil, c.Unavailable
	}
	return data, nil
}

func (api M2API) ServeDevices(w http.ResponseWriter, r *http.Request, rows DeviceRows) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r == nil || r.URL == nil {
		deviceHTTPError(w, c.Invalid)
		return
	}
	method, path := r.Method, r.URL.Path
	isPost := method == http.MethodPost
	var target string
	if isPost && strings.HasPrefix(path, "/v1/devices/") && strings.HasSuffix(path, "/actions") {
		target = strings.TrimSuffix(strings.TrimPrefix(path, "/v1/devices/"), "/actions")
	}
	if !(method == http.MethodGet && path == "/v1/devices") && !(isPost && deviceComponent.MatchString(target) && path == "/v1/devices/"+target+"/actions") {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
		return
	}
	if nilDeviceInput(api.Authority) {
		deviceHTTPError(w, c.Unavailable)
		return
	}
	ticket, key, body, err := api.verifyPrivate(r, method, path, isPost)
	if err != nil {
		deviceHTTPError(w, err)
		return
	}
	ctx := r.Context()
	var data []byte
	if nilDeviceInput(rows) {
		deviceHTTPError(w, c.Unavailable)
		return
	}
	if isPost {
		action, err := decodeDeviceAction(body, target, key)
		if err != nil {
			deviceHTTPError(w, err)
			return
		}
		result, err := api.changeDevice(ctx, ticket, key, action, rows)
		if err != nil {
			deviceHTTPError(w, err)
			return
		}
		value, err := encodeDeviceResult(result)
		if err != nil {
			deviceHTTPError(w, err)
			return
		}
		data, err = marshalDeviceResponse(value)
		if err != nil {
			deviceHTTPError(w, err)
			return
		}
	} else {
		data, err = api.listDevicesHTTP(ctx, ticket, rows)
		if err != nil {
			deviceHTTPError(w, err)
			return
		}
	}
	if ctx.Err() != nil {
		deviceHTTPError(w, c.Unavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
