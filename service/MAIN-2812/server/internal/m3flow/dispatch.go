package m3flow

import (
	"time"
	c "ultratel.local/chat/internal/chatcore"
	flow "ultratel.local/chat/internal/chatflow"
	d "ultratel.local/chat/internal/devices"
	g "ultratel.local/chat/internal/groups"
	md "ultratel.local/chat/internal/media"
	q "ultratel.local/chat/internal/quota"
	rr "ultratel.local/chat/internal/restart"
	s "ultratel.local/chat/internal/storage"
	m "ultratel.local/chat/internal/messages"
	sy "ultratel.local/chat/internal/sync"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// @F2b F2c F1b H2a H2b
// Keep network I/O out of DB transactions: this writes intent/leases and consumes a separately verified inventory.
type UploadState struct {
	Media         md.Context
	Evidence      s.Evidence
	Part          int
	Offset, Bytes int64
	TTL           time.Duration
	Event         string
	Sequence      uint64
}
type Transfer struct {
	Book   q.Book
	Object s.Object
	Permit s.Permit
}
type TransferTx interface {
	LoadTransfer(c.Actor, c.Command) (UploadState, error)
	WriteTransfer(Transfer) error
}

func TransferOnce(db c.Atom, t d.Ticket, cmd c.Command) (c.Receipt, error) {
	return c.CommitOnce(db, t, cmd, func(raw c.Transaction, a c.Actor) (c.Receipt, []c.Change, error) {
		empty := c.Receipt{}
		tx, ok := raw.(TransferTx)
		if !ok {
			return empty, nil, c.Unavailable
		}
		x, e := tx.LoadTransfer(a, cmd)
		if e != nil {
			return empty, nil, e
		}
		st := x.Media
		o := st.Object
		h := st.Hold
		if x.Event == "" || x.Sequence == 0 || o.ID == "" || cmd.Resource != o.ID || h.Object != o.ID || h.Owner != a.Key() || h.Bytes != o.Plain || h.Kind != o.Kind {
			return empty, nil, c.Stale
		}
		out := Transfer{Book: st.Balance, Object: o}
		event := "quota.reserved"
		subject := h.ID
		switch cmd.Kind {
		case "reserveSpace":
			out.Book, e = q.ReserveSpace(a, st.Policy, st.Balance, h)
		case "beginObject", "signPart", "finishObject":
			if _, e = md.Start(a, st); e != nil {
				return empty, nil, e
			}
			if st.Room.Kind == c.Group {
				st.Room = st.Members.Room(o.Kind, a.At)
			}
			subject = o.ID
			event = "object.staged"
			if cmd.Kind == "signPart" {
				out.Permit, e = s.PutPart(a, st.Room, o, st.Zone, x.Part, x.TTL)
				if e == nil && (out.Permit.Offset != x.Offset || out.Permit.Bytes != x.Bytes) {
					return empty, nil, c.Invalid
				}
			}
			if cmd.Kind == "finishObject" {
				out.Object, e = s.Complete(a, st.Room, o, st.Zone, x.Evidence)
				event = "object.ready"
			}
		default:
			return empty, nil, c.Invalid
		}
		if e != nil {
			return empty, nil, e
		}
		if e = tx.WriteTransfer(out); e != nil {
			return empty, nil, e
		}
		return c.Receipt{EventID: x.Event, Subject: subject, Seq: x.Sequence, Revision: out.Book.Version}, []c.Change{{Kind: event, Scope: "self", Audience: a.Key(), Subject: subject, Revision: out.Book.Version}}, nil
	})
}

// @H2b H2c F1c F1d
// Read is bound to the exact row and cannot be authorized with a raw object identifier.
func Read(a c.Actor, row md.Row, ctx md.Context, grant s.Grant, ttl time.Duration) (s.Permit, error) {
	room := ctx.Room
	if room.Kind == c.Group {
		if room.ID != ctx.Members.ID || room.Version != ctx.Members.Version {
			return s.Permit{}, c.Stale
		}
		room = ctx.Members.Room(row.Message.Kind, a.At)
	}
	if !ctx.Directory.Live(a.Key()) {
		return s.Permit{}, c.Denied
	}
	return s.AuthorizeObject(a, room, row.Message, row.Reference, grant, ctx.Object, ctx.Zone, ttl)
}

// @A4c G1b G1c F1b F2a
// Wrap C3's transaction. Do not let the old generic path introduce a media reference or stale quote.
type Boundary struct {
	Membership  g.Group
	Route       *rr.Route
	RetiredPeer bool
	Destination c.Key
	Kind        string
	Limits      q.Policy
}
type Source interface {
	flow.Writer
	Boundary(c.Actor, flow.Request) (Boundary, error)
}
type Guarded struct{ Source }

func (w Guarded) ResolveSend(a c.Actor, in flow.Request) (flow.State, error) {
	no := flow.State{}
	st, e := w.Source.ResolveSend(a, in)
	if e != nil {
		return no, e
	}
	b, e := w.Boundary(a, in)
	if e != nil {
		return no, e
	}
	kind := in.Input.Kind
	class := b.Kind
	switch kind {
	case "text":
		if class != "text" && class != "link" && class != "emoji" {
			return no, c.Invalid
		}
	case "contact", "location":
		if class != "text" {
			return no, c.Invalid
		}
	case "poll":
		if class != "poll" {
			return no, c.Invalid
		}
	default:
		return no, c.Denied
	}
	if st.Room.Kind == c.Group {
		if b.Membership.ID != st.Room.ID || b.Membership.Version != st.Room.Version || !b.Membership.Can(a.Key(), class, c.Key{}, a.At) {
			return no, c.Denied
		}
		st.Room = b.Membership.Room(class, a.At)
	}
	if st.Room.Kind == c.Direct && b.RetiredPeer {
		route := b.Route
		if route == nil || route.Room.ID != st.Room.ID {
			return no, c.Stale
		}
		var quote uint64
		if in.Input.Quote.Source != "" {
			if st.Original == nil {
				return no, c.Invalid
			}
			quote = st.Original.Seq
		}
		if e = route.Accept(a, st.Directory, b.Destination, st.Room.Version, st.Allocation.Seq, quote); e != nil {
			return no, e
		}
		st.Room = route.Room
	}
	bound, ok := b.Limits.TTL["message"]
	if !ok || b.Limits.Revision == 0 {
		return no, c.Unavailable
	}
	st.Cap = bound
	return st, nil
}

type guardedDB struct{ c.Atom }

func (db guardedDB) Within(k c.Key, id string, apply func(c.Transaction) error) error {
	return db.Atom.Within(k, id, func(tx c.Transaction) error {
		v, ok := tx.(Source)
		if !ok {
			return c.Unavailable
		}
		if refs, yes := tx.(flow.EnvelopeSource); yes {
			return apply(struct { Guarded; flow.EnvelopeSource }{Guarded{v},refs})
		}
		return apply(Guarded{v})
	})
}
func Send(db c.Atom, t d.Ticket, cmd c.Command, in flow.Request) (c.Receipt, error) {
	if db == nil {
		return c.Receipt{}, c.Unavailable
	}
	return flow.Send(guardedDB{db}, t, cmd, in)
}

// @G1a G1b G1c F1b H2a F2b
func Write(db c.Atom, t d.Ticket, cmd c.Command) (c.Receipt, error) {
	switch cmd.Kind {
	case "publishAttachment":
		return md.Publish(db, t, cmd)
	case "reserveSpace", "beginObject", "signPart", "finishObject":
		return TransferOnce(db, t, cmd)
	case "createGroup", "joinGroup", "groupAction":
		return g.Apply(db, t, cmd)
	}
	return c.Receipt{}, c.Denied
}

// @H2c H2b H3b
// A fenced object stays unavailable if the private-store delete or its confirmation fails.
type Collector interface {
	LockAndCensus(string) (s.Object, s.Census, error)
	MarkFenced(s.Object) error
	RemoveVersion(s.Object) (s.Deletion, error)
	RecordAbsent(s.Object, s.Deletion) error
}

func Collect(store Collector, id string) error {
	if store == nil || id == "" {
		return c.Invalid
	}
	obj, before, e := store.LockAndCensus(id)
	if e != nil || obj.ID != id {
		return c.Stale
	}
	if obj.Deleted {
		return nil
	}
	marked, e := s.Fence(obj, before)
	if e != nil {
		return e
	}
	if e = store.MarkFenced(marked); e != nil {
		return e
	}
	proof, e := store.RemoveVersion(marked)
	if e != nil {
		return e
	}
	now, after, e := store.LockAndCensus(id)
	if e != nil || proof.Checked.Before(before.At) || now != marked {
		return c.Stale
	}
	closed, e := s.Confirm(now, after, proof)
	if e != nil {
		return e
	}
	return store.RecordAbsent(closed, proof)
}

// The protected A3 authority verifies the request, not a user-supplied actor.
// A unit is created only inside the transaction; no side effects on acquisition.
type M2Unit interface {
	q.ReservationUnit
	flow.M2Domain
	flow.HistoryDomain
	ResolveSend(c.Actor,flow.Request) (flow.State,error)
	StoreSend(m.Message,*sy.Draft) error
	Boundary(c.Actor,flow.Request) (Boundary,error)
}
type M2Authority interface {
	c.M2Access
	Environment() string
	VerifyM2(context.Context,string,string,string,string,string,[]byte) (d.Ticket,error)
	OpenM2(context.Context,*sql.Tx) (M2Unit,error)
}
type M2API struct {
	DB *sql.DB
	Authority M2Authority
}
type m2Tx struct { c.Transaction; M2Unit }

type wireFields map[string]json.RawMessage
func parseFields(body []byte) (wireFields,error) {
	if len(body)==0 || !utf8.Valid(body) { return nil,c.Invalid }
	decoder:=json.NewDecoder(bytes.NewReader(body))
	open,e:=decoder.Token(); if e!=nil || open!=json.Delim('{') { return nil,c.Invalid }
	out:=wireFields{}
	for decoder.More() {
		tok,e:=decoder.Token(); k,ok:=tok.(string)
		if !ok || e!=nil || k=="" || len(out)>=24 || out[k]!=nil { return nil,c.Invalid }
		var raw json.RawMessage
		if decoder.Decode(&raw)!=nil || bytes.Equal(raw,[]byte("null")) { return nil,c.Invalid }
		out[k]=raw
	}
	end,e:=decoder.Token(); if e!=nil || end!=json.Delim('}') || decoder.Decode(new(any))!=io.EOF { return nil,c.Invalid }
	return out,nil
}

// Decode exact JSON names, rejecting null, omitted required fields, aliases and
// extra fields. Values (including string arrays) are canonicalized before binding.
func (src wireFields) decode(op,resource,key string) (flow.Request,flow.Values,[]byte,error) {
	var input flow.Request
	var v flow.Values
	canonical:=map[string]any{}
	bad:=false
	field:=func(name string,dest any,required bool) bool {
		raw,found:=src[name]; if !found { if required { bad=true }; return false }
		delete(src,name)
		if json.Unmarshal(raw,dest)!=nil { bad=true; return false }
		switch x:=dest.(type) {
		case *string: if *x=="" && name!="emoji" || strings.IndexByte(*x,0)>=0 || strings.ContainsRune(*x,'\uFFFD') { bad=true }
		case *uint64: if *x>9007199254740991 { bad=true }
		case *[]string:
			seen:=map[string]bool{}
			for _,item:=range *x { if seen[item] || item=="" || strings.IndexByte(item,0)>=0 { bad=true }; seen[item]=true }
		}
		canonical[name]=dest
		return true
	}
	if op!="resolveContact" && op!="syncContacts" && op!="retentionPolicy" { field("revision",&v.Revision,true) }
	switch op {
	case "retentionPolicy":
		var amount uint64
		field("policy_version",&v.Revision,true)
		field("duration",&amount,true)
		field("unit",&v.Duration.Unit,true)
		if v.Revision==0 || amount>uint64(^uint(0)>>1) { bad=true }
		switch v.Duration.Unit {
		case "off": if amount!=0 { bad=true }
		case "minute","hour","day","month","year": if amount==0 { bad=true }
		default: bad=true
		}
		v.Duration.Amount=int(amount)
	case "sendMessage":
		msg:=&input.Input
		field("chat",&input.Room,true); field("client_message_id",&msg.ClientID,true)
		field("kind",&msg.Kind,true); field("envelope",&msg.Body.Ref,true)
		msg.RoomVersion=v.Revision
		quote:=field("quote_id",&msg.Quote.Source,false)
		if field("quote_version",&msg.Quote.Version,false)!=quote || field("quote_envelope",&msg.Quote.Excerpt.Ref,false)!=quote || quote && msg.Quote.Version==0 { bad=true }
		if field("draft_version",&input.DraftVersion,false) && input.DraftVersion==0 { bad=true }
		// Media goes only through the verified object publication transaction.
		if msg.ClientID!=key || v.Revision==0 { bad=true }
		switch msg.Kind { case "text","contact","location","poll": default: bad=true }
	case "editMessage","messageAction":
		field("chat",&v.Chat,true)
		if v.Revision==0 { bad=true }
		if op=="editMessage" {
			field("envelope",&v.Envelope,true)
		} else {
			field("action",&v.Action,true)
			switch v.Action {
			case "react":
				field("emoji",&v.Emoji,true)
				if len(v.Emoji)>64 || !utf8.ValidString(v.Emoji) || strings.IndexFunc(v.Emoji,func(r rune) bool { return r<0x20 || r>=0x7f && r<=0x9f })>=0 { bad=true }
			case "pin","unpin","remove":
				field("visibility",&v.Visibility,true)
				if v.Visibility!="self" && v.Visibility!="all" { bad=true }
			default: bad=true
			}
		}
	case "messageReceipt":
		field("chat",&v.Chat,true); field("receipt",&v.Status,true)
		if v.Status!="read" && v.Status!="delivered" { bad=true }
	case "saveDraft": field("sealed_text",&v.Sealed,false)
	case "contactConsent": field("enabled",&v.Enabled,true); field("explicit_settings",&v.Explicit,false)
	case "syncContacts":
		field("consent_version",&v.Revision,true); field("numbers",&v.Numbers,true)
		if v.Revision==0 { bad=true }
	case "putContact","resolveContact":
		field("by",&v.Selector.By,true); field("selector",&v.Selector.Value,true)
		switch v.Selector.By { case "phone","qr","username": default: bad=true }
		if op=="putContact" { field("alias_envelope",&v.Alias,false) }
	case "bindTarget":
		field("platform",&v.Platform,true); field("environment",&v.Environment,true); field("enabled",&v.Enabled,true)
		if field("push_handle",&v.Handle,false)!=v.Enabled { bad=true }
	case "alertSettings":
		x:=&v.Prefs
		field("kinds",&x.Kinds,true); field("sound",&x.Sound,true); field("vibrate",&x.Vibrate,true)
		field("badge",&x.Badge,true); field("tone",&x.Tone,true); field("ring",&x.Ring,true)
		field("mentions",&x.Mentions,false); field("replies",&x.Replies,false)
		room:=field("chat",&v.Chat,false)
		if field("mute",&x.Mode,false)!=room || field("mute_until",&x.Until,false)!=(x.Mode=="timed") { bad=true }
	default: bad=true
	}
	if bad || len(src)!=0 { return flow.Request{},flow.Values{},nil,c.Invalid }
	encoded,e:=json.Marshal([]any{"M2",op,resource,canonical}); if e!=nil { return flow.Request{},flow.Values{},nil,c.Invalid }
	return input,v,encoded,nil
}

func m2Route(method,path string) (string,string) {
	for pattern,op:=range map[string]string{
		"POST /v1/quota/reserve":"reserveSpace",
		"POST /v1/operations/send-status":"reconcileSend",
		"POST /v1/objects/read":"readObject", "POST /v1/objects/block":"readSealedBlock",
		"POST /v1/messages":"sendMessage", "PUT /v1/contacts/consent":"contactConsent",
		"POST /v1/contacts/resolve":"resolveContact", "POST /v1/contacts/sync":"syncContacts",
		"PUT /v1/alerts/preferences":"alertSettings", "PUT /v1/alerts/targets":"bindTarget",
		"GET /v1/sync":"syncEvents",
	} { if method+" "+path==pattern { return op,op } }
	for _,p:=range [][4]string{
		{"/v1/messages/","/receipt","messageReceipt","PUT"},
		{"/v1/messages/","","editMessage","PATCH"},
		{"/v1/messages/","/actions","messageAction","POST"},
		{"/v1/retention/","","retentionPolicy","PUT"},
		{"/v1/contacts/","","putContact","PUT"},
		{"/v1/sync/drafts/","","saveDraft","PUT"},
	} {
		if method!=p[3] || !strings.HasPrefix(path,p[0]) || !strings.HasSuffix(path,p[1]) { continue }
		id:=strings.TrimSuffix(strings.TrimPrefix(path,p[0]),p[1])
		if p[0]+id+p[1]==path && id!="" && id!="." && id!=".." && !strings.ContainsAny(id,"/\\%\x00\r\n") { return p[2],id }
	}
	return "",""
}

func (api M2API) read(ctx context.Context,t d.Ticket,op string,query url.Values,v flow.Values)(map[string]any,error){
	tx,err:=api.DB.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable}); if err!=nil { return nil,c.Unavailable }
	defer tx.Rollback()
	a,err:=api.Authority.LockActor(ctx,tx,t); if err!=nil { return nil,err }
	if a.Ticket!=t || a.Authorize()!=nil { return nil,c.Denied }
	unit,err:=api.Authority.OpenM2(ctx,tx); if err!=nil || unit==nil { return nil,c.Unavailable }
	var result map[string]any
	switch op {
	case "resolveContact": result,err=flow.Lookup(a,unit,v.Selector)
	case "syncEvents":
		for name,list:=range query {
			if len(list)!=1 || list[0]=="" || name!="limit" && name!="cursor" && name!="generation" { return nil,c.Invalid }
		}
		limit,e:=strconv.Atoi(query.Get("limit")); if e!=nil || limit<1 || limit>100 { return nil,c.Invalid }
		if query.Get("generation")!=strconv.FormatUint(a.Key().Generation,10) { return nil,c.Stale }
		result,err=flow.PullM2(ctx,tx,a,unit,query.Get("cursor"),limit)
	default: return nil,c.Invalid
	}
	if err!=nil { return nil,err }
	live,e:=api.Authority.LockActor(ctx,tx,t); if e!=nil || live.Ticket!=t || live.At.Before(a.At) || live.Authorize()!=nil { return nil,c.Denied }
	if tx.Commit()!=nil { return nil,c.Unavailable }; return result,nil
}

func (api M2API) reserve(ctx context.Context,t d.Ticket,atom c.Atom,key string,f wireFields) (map[string]any,error) {
	var object,kind,requestID string
	var size int64
	if len(f)!=4 || json.Unmarshal(f["object"],&object)!=nil || json.Unmarshal(f["kind"],&kind)!=nil ||
		json.Unmarshal(f["size"],&size)!=nil || json.Unmarshal(f["request_id"],&requestID)!=nil ||
		object=="" || strings.ContainsAny(object+requestID,"\x00\uFFFD") || requestID!=key || size<1 || size>s.MaxFile { return nil,c.Invalid }
	switch kind { case "image","video","file","voice": default: return nil,c.Invalid }
	canonical,err:=json.Marshal([]any{"M2","reserveSpace",object,map[string]any{"object":object,"kind":kind,"size":size,"request_id":requestID}})
	if err!=nil { return nil,c.Invalid }
	sum:=sha256.Sum256(canonical)
	cmd:=c.Command{Actor:c.Key{ID:t.Scope.Account,Generation:t.Scope.Generation},ID:key,Kind:"reserveSpace",Resource:object,ContentBinding:hex.EncodeToString(sum[:])}
	receipt,err:=q.ReserveOnce(atom,t,cmd,kind,size); if err!=nil { return nil,err }
	if receipt.Subject=="" { return nil,c.Unavailable }
	tx,err:=api.DB.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable}); if err!=nil { return nil,c.Unavailable }
	defer tx.Rollback()
	a,err:=api.Authority.LockActor(ctx,tx,t); if err!=nil { return nil,err }
	if a.Ticket!=t || a.Authorize()!=nil || a.Key()!=cmd.Actor { return nil,c.Denied }
	unit,err:=api.Authority.OpenM2(ctx,tx); if err!=nil || unit==nil { return nil,c.Unavailable }
	h,err:=unit.ReadHold(a,receipt.Subject); if err!=nil { return nil,err }
	if h.Owner!=a.Key() { return nil,c.Denied }
	if h.ID!=receipt.Subject || h.Object!=object || h.Kind!=kind || h.Bytes!=size || !h.Until.After(a.At) { return nil,c.Stale }
	live,err:=api.Authority.LockActor(ctx,tx,t)
	if err!=nil || live.Ticket!=t || live.Key()!=a.Key() || live.At.Before(a.At) || live.Authorize()!=nil { return nil,c.Denied }
	if !h.Until.After(live.At) { return nil,c.Stale }
	if tx.Commit()!=nil { return nil,c.Unavailable }
	return map[string]any{"reservation":receipt.Subject,"deadline":h.Until.UTC().Format(time.RFC3339Nano)},nil
}

func (api M2API) dispatch(r *http.Request,op,resource string) (map[string]any,error) {
	ctx:=r.Context()
	if api.DB==nil || api.Authority==nil || r.TLS==nil || r.URL.IsAbs() || r.URL.ForceQuery || r.URL.RawPath!="" ||
		r.Header.Get("Cookie")!="" || r.Header.Get("Content-Encoding")!="" { return nil,c.Denied }
	auth,proof,key:=r.Header.Get("Authorization"),r.Header.Get("X-Device-Proof"),r.Header.Get("Idempotency-Key")
	if len(r.Header.Values("Authorization"))!=1 || len(r.Header.Values("X-Device-Proof"))!=1 || !strings.HasPrefix(auth,"Bearer ") || len(auth)<=7 || proof=="" { return nil,c.Denied }
	var body []byte
	query,err:=url.ParseQuery(r.URL.RawQuery); if err!=nil { return nil,c.Invalid }
	if op=="syncEvents" {
		if r.ContentLength!=0 || len(r.TransferEncoding)!=0 || len(r.Header.Values("Idempotency-Key"))!=0 { return nil,c.Invalid }
	} else {
		if op=="readObject" || op=="readSealedBlock" {
			if len(r.Header.Values("Idempotency-Key"))!=0 { return nil,c.Invalid }
		} else if len(r.Header.Values("Idempotency-Key"))!=1 || key=="" || len(key)>512 { return nil,c.Invalid }
		if r.URL.RawQuery!="" ||
			len(r.Header.Values("Content-Type"))!=1 || r.Header.Get("Content-Type")!="application/json" { return nil,c.Invalid }
		body,err=io.ReadAll(io.LimitReader(r.Body,1048577)); if err!=nil || len(body)>1048576 { return nil,c.Invalid }
	}
	t,err:=api.Authority.VerifyM2(ctx,auth[7:],proof,r.Method,"https://"+r.Host+r.URL.RequestURI(),key,bytes.Clone(body))
	if err!=nil { return nil,err }; if !t.Scope.Valid() || t.Epoch==0 || t.Session=="" { return nil,c.Denied }
	if op=="reconcileSend" {
		// A fresh proof binds the status route to the original send JSON and key.
		if ctx.Err()!=nil { return nil,c.Unavailable }
		return api.ReconcileSend(ctx,t,key,body)
	}
	if op=="syncEvents" { return api.read(ctx,t,op,query,flow.Values{}) }
	fields,err:=parseFields(body); if err!=nil { return nil,err }
	if op=="readObject" || op=="readSealedBlock" { return api.object(ctx,t,op,fields) }
	atom:=c.SQLAtom{DB:api.DB,Ctx:ctx,Access:api.Authority,Bind:func(tx *sql.Tx,base c.Transaction)c.Transaction{
		unit,e:=api.Authority.OpenM2(ctx,tx); if e!=nil || unit==nil { return nil }
		return m2Tx{base,unit}
	}}
	if op=="reserveSpace" { return api.reserve(ctx,t,atom,key,fields) }
	input,v,canonical,err:=fields.decode(op,resource,key); if err!=nil { return nil,err }
	if op=="resolveContact" { return api.read(ctx,t,op,nil,v) }
	if op=="sendMessage" { resource=input.Room }
	if op=="bindTarget" {
		if v.Environment!=api.Authority.Environment() { return nil,c.Denied }
		scope,e:=json.Marshal(t); if e!=nil { return nil,c.Unavailable }; canonical=append(append(canonical,0),scope...)
	}
	sum:=sha256.Sum256(canonical)
	cmd:=c.Command{Actor:c.Key{ID:t.Scope.Account,Generation:t.Scope.Generation},ID:key,Kind:op,Resource:resource,ContentBinding:hex.EncodeToString(sum[:])}
	var receipt c.Receipt
	switch {
	case op=="sendMessage":
		receipt,err=Send(atom,t,cmd,input)
	case op=="messageAction" && v.Action=="remove":
		cmd.Kind="removeMessage"
		receipt,err=flow.Remove(atom,t,cmd,v.Chat,v.Revision,v.Visibility)
	case op=="retentionPolicy":
		receipt,err=flow.ChangeRetention(atom,t,cmd,v.Revision,v.Duration)
	default:
		receipt,err=flow.MutateM2(atom,t,cmd,v)
	}
	if err!=nil { return nil,err }
	out:=map[string]any{"revision":receipt.Revision,"event_id":receipt.EventID}
	if op=="retentionPolicy" {
		if receipt.Seq>=9007199254740991 { return nil,c.Unavailable }
		out["effective_from"]=receipt.Seq+1
	}
	if op=="sendMessage" || op=="messageReceipt" || op=="editMessage" || op=="messageAction" {
		if receipt.Subject=="" || receipt.At.IsZero() || receipt.Seq==0 { return nil,c.Unavailable }
		out["message_id"],out["seq"],out["sent_at"]=receipt.Subject,receipt.Seq,receipt.At.UTC().Format(time.RFC3339Nano)
	}
	return out,nil
}

func (api M2API) ServeHTTP(w http.ResponseWriter,r *http.Request) {
	w.Header().Set("Cache-Control","no-store")
	w.Header().Set("Content-Type","application/json")
	w.Header().Set("X-Content-Type-Options","nosniff")
	op,resource:=m2Route(r.Method,r.URL.Path)
	if op=="" { w.WriteHeader(http.StatusNotFound); return }
	out,err:=api.dispatch(r,op,resource)
	code:=http.StatusOK
	if err!=nil {
		code=http.StatusServiceUnavailable
		switch {
		case errors.Is(err,c.Denied): code=http.StatusForbidden
		case errors.Is(err,c.Stale): code=http.StatusConflict
		case errors.Is(err,c.Invalid): code=http.StatusUnprocessableEntity
		}
		if op=="readObject" || op=="readSealedBlock" {
			reason:="unavailable"
			switch code { case 403: reason="denied"; case 409: reason="stale"; case 422: reason="invalid" }
			out=map[string]any{"reason":reason}
		} else {
			corr,e:=c.NewEventID(); if e!=nil { w.WriteHeader(http.StatusServiceUnavailable); return }
			out=map[string]any{"code":http.StatusText(code),"correlation_id":corr}
			if op=="reserveSpace" && errors.Is(err,q.Insufficient) {
				code=http.StatusUnprocessableEntity
				out["code"]="SAVED_CLEANUP_REQUIRED"
			}
			var limit *flow.RetentionLimit
			if op=="retentionPolicy" && errors.As(err,&limit) && limit!=nil && limit.Max.Amount>0 {
				code=http.StatusUnprocessableEntity
				out["code"]="MAX_DURATION"
				out["safe_limit"]=strconv.Itoa(limit.Max.Amount)
				out["unit"]=limit.Max.Unit
			}
		}
	}
	w.WriteHeader(code); _=json.NewEncoder(w).Encode(out)
}

// ST reads use a dedicated opaque lease, never an R2 URL. The provider locks
// ref, session, membership and object against revocation in each transaction.
// Fetch must constrain the response to the indicated immutable version and
// exact range. It owns its private bucket credentials; no plaintext leaves it.
type ObjectReader interface {
	ResolveRead(context.Context,*sql.Tx,c.Actor,string,string) (md.Row,md.Context,s.Grant,error)
	FetchSealed(context.Context,string,string,string,int64,[]byte) (int,error)
}
const ObjectLeaseDDL = `CREATE TABLE m2.object_leases (
 token_hash bytea PRIMARY KEY CHECK(octet_length(token_hash)=32), scope_hash bytea NOT NULL,
 owner_id text NOT NULL, generation bigint NOT NULL, room text NOT NULL, ref text NOT NULL,
 ref_rev bigint NOT NULL, room_rev bigint NOT NULL, zone text NOT NULL, obj text NOT NULL,
 obj_rev text NOT NULL, cipher_bytes bigint NOT NULL CHECK(cipher_bytes>0), expires timestamptz NOT NULL);
 CREATE INDEX object_lease_expiry ON m2.object_leases(expires);
 CREATE INDEX object_lease_by_ref ON m2.object_leases(room,ref,owner_id,generation);`
const blockSize int64 = 192*1024

// A fresh transaction per decision: never do a bucket round-trip under a
// membership lock. A revoked session cannot finish an in-flight block.
func (api M2API) authorizeRead(ctx context.Context, source ObjectReader, t d.Ticket, room,ref,token string, issue bool) (s.Permit,error) {
	var zero s.Permit
	raw,e:=json.Marshal(t); if e!=nil { return zero,c.Unavailable }
	scope:=sha256.Sum256(raw); digest:=sha256.Sum256([]byte(token))
	tx,e:=api.DB.BeginTx(ctx,&sql.TxOptions{Isolation:sql.LevelSerializable}); if e!=nil { return zero,c.Unavailable }
	defer tx.Rollback()
	a,e:=api.Authority.LockActor(ctx,tx,t); if e!=nil { return zero,e }
	if a.Ticket!=t || a.Authorize()!=nil { return zero,c.Denied }
	k:=a.Key()
	var expected s.Permit
	if !issue {
		e=tx.QueryRowContext(ctx,`SELECT ref_rev,room_rev,zone,obj,obj_rev,cipher_bytes,expires
		FROM m2.object_leases WHERE token_hash=$1 AND scope_hash=$2 AND owner_id=$3 AND generation=$4
		AND room=$5 AND ref=$6 AND expires>$7 FOR SHARE`,digest[:],scope[:],k.ID,k.Generation,room,ref,a.At).
		Scan(&expected.ReferenceVersion,&expected.RoomVersion,&expected.Zone,&expected.Object,&expected.Version,&expected.Bytes,&expected.Until)
		if errors.Is(e,sql.ErrNoRows) { return zero,c.Denied }; if e!=nil { return zero,c.Unavailable }
	}
	row,state,grant,e:=source.ResolveRead(ctx,tx,a,room,ref); if e!=nil { return zero,e }
	if state.Room.ID!=room || row.Reference.ID!=ref || row.Link { return zero,c.Denied }
	p,e:=Read(a,row,state,grant,5*time.Minute); if e!=nil { return zero,e }
	if p.Method!="GET" || p.Viewer!=k || p.Device!=t.Scope.Device || p.Session!=t.Session || p.Epoch!=t.Epoch ||
		p.Reference!=ref || p.ReferenceVersion==0 || p.RoomVersion==0 || p.Bytes<1 || p.Bytes>9007199254740991 { return zero,c.Denied }
	p.Until=p.Until.UTC().Truncate(time.Microsecond)
	if issue {
		res,err:=tx.ExecContext(ctx,`INSERT INTO m2.object_leases
		(token_hash,scope_hash,owner_id,generation,room,ref,ref_rev,room_rev,zone,obj,obj_rev,cipher_bytes,expires)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,digest[:],scope[:],k.ID,k.Generation,
		room,ref,p.ReferenceVersion,p.RoomVersion,p.Zone,p.Object,p.Version,p.Bytes,p.Until)
		if err!=nil { return zero,c.Unavailable }; if n,err:=res.RowsAffected(); err!=nil || n!=1 { return zero,c.Unavailable }
	} else {
		if expected.ReferenceVersion!=p.ReferenceVersion || expected.RoomVersion!=p.RoomVersion || expected.Zone!=p.Zone ||
			expected.Object!=p.Object || expected.Version!=p.Version || expected.Bytes!=p.Bytes || expected.Until.After(p.Until) { return zero,c.Stale }
		p.Until=expected.Until.UTC()
	}
	live,e:=api.Authority.LockActor(ctx,tx,t); if e!=nil || live.Ticket!=t || live.Authorize()!=nil || live.At.Before(a.At) || !p.Until.After(live.At) { return zero,c.Denied }
	if tx.Commit()!=nil { return zero,c.Unavailable }; return p,nil
}

// readSealedBlock is the private ST transport of the issued permit, not an
// alternative object lookup. Offset is in ciphertext bytes, never decoded size.
func (api M2API) object(ctx context.Context,t d.Ticket,op string,f wireFields) (map[string]any,error) {
	source,ok:=api.Authority.(ObjectReader); if !ok { return nil,c.Unavailable }
	var room,ref,token string
	var epoch uint64
	if json.Unmarshal(f["room"],&room)!=nil || json.Unmarshal(f["reference"],&ref)!=nil || json.Unmarshal(f["epoch"],&epoch)!=nil ||
		room=="" || ref=="" || strings.ContainsAny(room+ref,"\x00\uFFFD") || epoch==0 { return nil,c.Invalid }
	if epoch!=t.Epoch { return nil,c.Denied }
	if op=="readObject" {
		if len(f)!=3 { return nil,c.Invalid }
		token,err:=c.NewEventID(); if err!=nil { return nil,err }
		p,err:=api.authorizeRead(ctx,source,t,room,ref,token,true); if err!=nil { return nil,err }
		return map[string]any{"permit":token,"deadline":p.Until.Format(time.RFC3339Nano)},nil
	}
	var offset int64
	if op!="readSealedBlock" || len(f)!=5 || json.Unmarshal(f["permit"],&token)!=nil || len(token)!=48 ||
		json.Unmarshal(f["offset"],&offset)!=nil || offset<0 || offset%blockSize!=0 { return nil,c.Invalid }
	p,err:=api.authorizeRead(ctx,source,t,room,ref,token,false); if err!=nil { return nil,err }
	if offset>=p.Bytes { return nil,c.Invalid }
	buf:=make([]byte,min(p.Bytes-offset,blockSize)); defer clear(buf)
	fetch,cancel:=context.WithDeadline(ctx,p.Until); defer cancel()
	n,err:=source.FetchSealed(fetch,p.Zone,p.Object,p.Version,offset,buf)
	if err!=nil || n!=len(buf) || fetch.Err()!=nil { return nil,c.Unavailable }
	encoded:=base64.StdEncoding.EncodeToString(buf)
	after,err:=api.authorizeRead(ctx,source,t,room,ref,token,false); if err!=nil { return nil,err }
	if after!=p || fetch.Err()!=nil { return nil,c.Denied }
	return map[string]any{"offset":offset,"total":p.Bytes,"sealed":encoded},nil
}
