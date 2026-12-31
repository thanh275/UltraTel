package host

import (
	"context"
	"database/sql"

	"ultratel.local/chat/internal/m3flow"
	"ultratel.local/chat/internal/rtc"
	inbox "ultratel.local/chat/m5inbox"
	r "ultratel.local/chat/m5runtime"
)

type ChatConnectors struct {
	OTP       OTPServices
	Deadline  SessionDeadline
	Feedback  SESFeedback
	Files     FileProvision
	Finish    m3flow.FinishSnapshot
	Resolve   rtc.TransportResolver
	Media     MediaPorts
	Subscribe TrackSubscription
	Events    EventVerifier
	Wake      WakeServices
}

// RunConnectedChat leaves ownership of all providers, including partial
// acquisitions by provide, with the original Prepare and its Close callback.
// Prepare must supply a trusted Consume that independently authenticates and
// consumes a one-use A3 proof. CurrentActor loads only after Consume succeeds.
// Trusted configuration must supply a fresh private bucket dedicated to a single
// environment. Trusted temporary credentials must not allow deletion by chat.
func RunConnectedChat(ctx context.Context, process ChatProcess, stores ChatStores, provide func(context.Context, *r.CatalogTrust, *sql.DB) (ChatConnectors, error)) error {
	prepare := stores.Prepare
	if !chatContextLive(ctx) || prepare == nil || provide == nil {
		return errChatUnavailable
	}
	env := process.Environment
	stores.Prepare = func(lifetime context.Context, catalog *r.CatalogTrust, policy, chat, rooms *sql.DB) (ChatPorts, error) {
		live := func() bool {
			select {
			case <-process.Revoked:
				return false
			default:
				return chatContextLive(lifetime)
			}
		}
		if !live() || catalog == nil || policy == nil || chat == nil || rooms == nil ||
			policy == chat || policy == rooms || chat == rooms {
			return ChatPorts{}, errChatUnavailable
		}
		ports, err := prepare(lifetime, catalog, policy, chat, rooms)
		h := ports.Host
		s := h.Services
		if err != nil || !live() || ports.Close == nil || ports.Serve == nil || ports.Next == nil ||
			h.Catalog != catalog || h.PolicyDB != policy || h.ChatDB != chat ||
			h.OwnerOrigin != process.Origins.Owner || h.PublicOrigin != process.Origins.API ||
			ports.Rooms.Rooms.Primary != rooms || ports.Rooms.Rooms.Environment != env ||
			ports.Enrollment.Primary != chat || ports.Enrollment.Environment != env ||
			ports.Deliveries.Join.DB != chat || ports.Deliveries.Environment != env || ports.Deliveries.MailFeedback != nil ||
			h.Consume == nil || h.Open == nil || h.Replay == nil || h.Verify == nil || h.Load != nil ||
			s.WebOrigin != "" || s.Events != nil || s.Entry.WebOrigin != "" || ports.Routes.WebOrigin != "" ||
			ports.Routes.Admit == nil || s.Entry.Admit != nil || h.Feed != nil || s.Feed != nil ||
			s.Gateway != nil || s.Zone != "" || s.Finish != nil || s.Adapter != nil || s.Resolver != nil {
			return ports, errChatUnavailable
		}
		// Only this run's authenticated transaction host can supply SQL pages.
		// Keep the independently prepared header and protected cursor services.
		history := &s.Private.History
		if history.SQLThread != nil || history.Resolve == nil || history.Stage == nil ||
			history.Catalog == nil || s.Private.Thread == nil {
			return ports, errChatUnavailable
		}
		if history.Thread == nil {
			history.SQLThread = h.Open
		}
		s.Private.Devices, err = inbox.GuardDevices(env, s.Private.Devices)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		connectors, err := provide(lifetime, catalog, chat)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		files, err := connectors.Files.open(lifetime, env, live, false)
		if err != nil || !live() || files == nil || files.environment != env || !files.current() {
			return ports, errChatUnavailable
		}
		events, err := BindEvents(lifetime, chat, process.Origins, connectors.Events)
		if err != nil || !live() || events == nil {
			return ports, errChatUnavailable
		}
		ports.Host.Load = inbox.CurrentActor(env)
		if ports.Host.Load == nil || !live() {
			return ports, errChatUnavailable
		}
		s.Events = events
		s.WebOrigin = process.Origins.Web
		routes, err := BindOTP(chat, env, ports.Routes, connectors.OTP)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		routes, err = bindAccess(env, routes, connectors.Deadline, live)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		finish, err := files.VerifiedFinish(connectors.Finish)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		if err := files.Bind(env, &s, finish); err != nil || !live() {
			return ports, errChatUnavailable
		}
		if err := BindCalls(lifetime, &s, process.Origins, env, connectors.Resolve, connectors.Media, connectors.Subscribe); err != nil || !live() {
			return ports, errChatUnavailable
		}
		if err := bindWake(lifetime, chat, env, h.Verify, &ports.Deliveries, connectors.Wake); err != nil || !live() {
			return ports, errChatUnavailable
		}
		feedback, err := connectors.Feedback.bind(lifetime, env, connectors.OTP.Send.Mail)
		if err != nil || !live() {
			return ports, errChatUnavailable
		}
		if err := bindMailFeedback(lifetime, chat, env, &ports.Deliveries, connectors.OTP.Send, feedback, live); err != nil || !live() {
			return ports, errChatUnavailable
		}
		ports.Routes = routes
		ports.Host.Services = s
		return ports, nil
	}
	return RunProvisionedChat(ctx, process, stores)
}
