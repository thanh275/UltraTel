package m4flow

import (
	"reflect"
	"sync"

	c "ultratel.local/chat/internal/chatcore"
	"ultratel.local/chat/internal/devices"
	"ultratel.local/chat/internal/rtc"
)

// ChannelFeed accepts channels from the authenticated RT adapter only.
type ChannelFeed struct {
	mu     sync.Mutex
	active *channelSubscription
}

type channelSubscription struct {
	connect func(devices.Ticket, c.Command, rtc.Connected) (func(), error)
	live    map[*func()]struct{}
}

var _ TransportFeed = (*ChannelFeed)(nil)

func NewChannelFeed() *ChannelFeed { return &ChannelFeed{} }

func (f *ChannelFeed) OnConnected(connect func(devices.Ticket, c.Command, rtc.Connected) (func(), error)) (func(), error) {
	if f == nil || connect == nil {
		return nil, c.Invalid
	}
	f.mu.Lock()
	if f.active != nil {
		f.mu.Unlock()
		return nil, c.Unavailable
	}
	s := &channelSubscription{connect: connect, live: make(map[*func()]struct{})}
	f.active = s
	f.mu.Unlock()

	return func() {
		f.mu.Lock()
		if f.active != s {
			f.mu.Unlock()
			return
		}
		f.active = nil
		live := s.live
		s.live = nil
		f.mu.Unlock()
		for detach := range live {
			(*detach)()
		}
	}, nil
}

func (f *ChannelFeed) Attach(t devices.Ticket, cmd c.Command, source rtc.Connected) (func(), error) {
	if f == nil || !t.Scope.Valid() || t.Session == "" || t.Epoch == 0 ||
		cmd.Actor != (c.Key{t.Scope.Account, t.Scope.Generation}) || cmd.Kind != "issueCallGrant" ||
		cmd.Resource == "" || cmd.ID == "" || cmd.ContentBinding == "" || source == nil {
		return nil, c.Invalid
	}
	v := reflect.ValueOf(source)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Ptr, reflect.Slice:
		if v.IsNil() {
			return nil, c.Invalid
		}
	}
	f.mu.Lock()
	s := f.active
	f.mu.Unlock()
	if s == nil {
		return nil, c.Unavailable
	}

	detach, err := s.connect(t, cmd, source)
	if err != nil || detach == nil {
		if detach != nil {
			detach()
		}
		return nil, c.Unavailable
	}
	f.mu.Lock()
	if f.active != s {
		f.mu.Unlock()
		detach()
		return nil, c.Unavailable
	}
	s.live[&detach] = struct{}{}
	f.mu.Unlock()

	return func() {
		f.mu.Lock()
		_, owned := s.live[&detach]
		delete(s.live, &detach)
		f.mu.Unlock()
		if owned {
			detach()
		}
	}, nil
}
