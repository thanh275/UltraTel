package host

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// EventConsume must honor ctx and atomically consume the single-use proof.
// The returned lease must remain independent of the admission context.
type EventConsume func(context.Context, EventGrant) (EventLease, error)

type EventLease struct {
	Current func() bool
	Changed <-chan struct{}
	Revoked <-chan struct{}
	Release func()
}

// Bound handshake and protocol writes, including automatic pong frames.
type eventConn struct {
	net.Conn
	ctx context.Context
	mu  sync.Mutex
}

func (c *eventConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !chatContextLive(c.ctx) || c.Conn.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		c.mu.Unlock()
		return 0, errChatUnavailable
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *eventConn) interrupt() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Conn.SetDeadline(time.Now()) != nil {
		_ = c.Conn.Close()
	}
}

type eventHijacker struct {
	http.ResponseWriter
	hijacker http.Hijacker
	ctx      context.Context
	conn     *eventConn
	done     chan struct{}
}

func (h *eventHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := h.hijacker.Hijack()
	if err != nil {
		return nil, nil, errChatUnavailable
	}
	if conn == nil || rw == nil || rw.Reader == nil || !chatContextLive(h.ctx) ||
		conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, nil, errChatUnavailable
	}
	h.conn = &eventConn{Conn: conn, ctx: h.ctx}
	h.done = make(chan struct{})
	context.AfterFunc(h.ctx, func() {
		defer close(h.done)
		h.conn.interrupt()
	})
	return h.conn, bufio.NewReadWriter(rw.Reader, bufio.NewWriter(h.conn)), nil
}

func NewEventChannel(life context.Context, origins Origins, environment string, consume EventConsume) (http.Handler, error) {
	if origins.Validate(environment) != nil || !chatContextLive(life) || consume == nil {
		return nil, errChatUnavailable
	}
	slots := make(chan struct{}, 512)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acceptEventRequest(r, origins) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok || !chatContextLive(life) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		ctx, cancel := context.WithTimeout(life, 5*time.Minute)
		h := &eventHijacker{ResponseWriter: w, hijacker: hijacker, ctx: ctx}
		defer func() {
			_ = recover()
			cancel()
			if h.done != nil {
				<-h.done
			}
		}()
		server := websocket.Server{
			Handshake: func(c *websocket.Config, r *http.Request) error {
				if !chatContextLive(ctx) {
					return errChatUnavailable
				}
				c.Protocol = []string{"ultratel.v1"}
				return nil
			},
			Handler: func(ws *websocket.Conn) {
				serveEventSocket(ctx, cancel, h.conn, ws, environment, consume)
			},
		}
		server.ServeHTTP(h, r)
	}), nil
}

func serveEventSocket(ctx context.Context, cancel context.CancelFunc, conn *eventConn, ws *websocket.Conn, environment string, consume EventConsume) {
	var workers sync.WaitGroup
	var lease EventLease
	defer func() {
		cancel()
		workers.Wait()
		if lease.Release != nil {
			lease.Release()
		}
	}()

	ws.MaxPayloadBytes = 12288
	conn.mu.Lock()
	ready := chatContextLive(ctx) && ws.SetDeadline(time.Now().Add(5*time.Second)) == nil
	conn.mu.Unlock()
	if !ready {
		return
	}
	var grant EventGrant
	opening := websocket.Codec{Unmarshal: func(b []byte, kind byte, v any) error {
		if kind != websocket.TextFrame {
			return errChatUnavailable
		}
		var err error
		grant, err = ParseEventGrant(b, environment)
		return err
	}}
	if opening.Receive(ws, nil) != nil {
		return
	}
	conn.mu.Lock()
	ready = chatContextLive(ctx) && ws.SetReadDeadline(time.Time{}) == nil
	conn.mu.Unlock()
	if !ready {
		return
	}

	workers.Add(1)
	go func() {
		defer workers.Done()
		defer cancel()
		defer func() { _ = recover() }()
		reject := websocket.Codec{Unmarshal: func([]byte, byte, any) error {
			return errChatUnavailable
		}}
		_ = reject.Receive(ws, nil)
	}()

	admission, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	var err error
	lease, err = consume(admission, grant)
	admitted := err == nil && chatContextLive(admission)
	finish()
	if !admitted || lease.Current == nil || lease.Changed == nil || lease.Revoked == nil || lease.Release == nil {
		return
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		select {
		case <-lease.Revoked:
			cancel()
		case <-ctx.Done():
		}
	}()

	live := func() bool {
		select {
		case <-lease.Revoked:
			return false
		default:
			return chatContextLive(ctx)
		}
	}
	send := func(message string) bool {
		return live() && lease.Current() && live() && websocket.Message.Send(ws, message) == nil
	}
	advisory := "refresh"
	if grant.Subscription == "control" {
		advisory = "control"
	}
	if !send(advisory) {
		return
	}
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-lease.Revoked:
			return
		case _, ok := <-lease.Changed:
			if !ok || !send(advisory) {
				return
			}
		case <-ticker.C:
			if !send("heartbeat") {
				return
			}
		}
	}
}
