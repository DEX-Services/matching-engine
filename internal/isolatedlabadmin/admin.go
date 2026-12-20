// Package isolatedlabadmin owns the optional profit-recovery cap for a
// disposable lab. It is not registered in the live engine or gateway.
package isolatedlabadmin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/isolatedlabstore"
)

const (
	Route            = "/internal/isolated-lab/profit-cap"
	Scale      int64 = 100_000_000
	DefaultCap int64 = 20_000_000
)

var (
	errInvalid = errors.New("invalid lab profit cap request")
	errState   = errors.New("lab profit cap state unavailable")
	safeID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$`)
	rateForm   = regexp.MustCompile(`^(0(\.[0-9]{1,8})?|1(\.0{1,8})?)$`)
)

type Store interface {
	Seed(context.Context, string, json.RawMessage, map[string]int64) error
	Load(context.Context, string) (isolatedlabstore.Snapshot, error)
	Apply(context.Context, isolatedlabstore.Request) (isolatedlabstore.Result, error)
	ReadEffect(context.Context, string, string) (isolatedlabstore.Request, isolatedlabstore.Result, error)
}

type Policy struct {
	Version  int64 `json:"version"`
	Enabled  bool  `json:"enabled"`
	CapAtoms int64 `json:"capAtoms"` // exact fraction in Scale units
}

type Audit struct {
	RequestID string    `json:"requestId"`
	Actor     string    `json:"actor"`
	At        time.Time `json:"at"`
	Old       Policy    `json:"old"`
	New       Policy    `json:"new"`
}

type Admin struct {
	store Store
	realm string
	now   func() time.Time
}

func (a *Admin) stream() string          { return "cap-config:" + a.realm }
func (a *Admin) effect(id string) string { return "cap-edit:" + a.realm + ":" + id }

// Open initializes the durable config only once. The optional boot
// authorization is per lab; no admin HTTP request can activate the policy.
// Reopening an existing realm with different boot authorization fails closed.
func Open(ctx context.Context, store Store, realm string, enabled bool) (*Admin, error) {
	if store == nil || !safeID.MatchString(realm) {
		return nil, errInvalid
	}
	a := &Admin{store: store, realm: realm, now: time.Now}
	initial := Policy{Version: 1, Enabled: enabled, CapAtoms: DefaultCap}
	err := a.seed(ctx, a.stream(), initial)
	if err != nil && !errors.Is(err, isolatedlabstore.ErrConflict) {
		return nil, err
	}
	current, err := a.Current(ctx)
	if err != nil {
		return nil, err
	}
	if current.Enabled != enabled {
		return nil, errState
	}
	return a, nil
}

func (a *Admin) seed(ctx context.Context, stream string, p Policy) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	// A config/incident policy stream never holds or moves assets.
	return a.store.Seed(ctx, stream, data, map[string]int64{"none": 0})
}

func decodePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil || p.Version <= 0 || p.CapAtoms < 0 || p.CapAtoms > Scale {
		return Policy{}, errState
	}
	return p, nil
}

func (a *Admin) Current(ctx context.Context) (Policy, error) {
	s, err := a.store.Load(ctx, a.stream())
	if err != nil {
		return Policy{}, err
	}
	p, err := decodePolicy(s.State)
	if err != nil || s.Version == math.MaxInt64 || p.Version != s.Version+1 {
		return Policy{}, errState
	}
	return p, nil
}

// SnapshotForIncident commits one immutable policy per fresh incident ID. A
// retry or restart returns its original snapshot, even if cap edits occurred.
// Concurrent creation selects the winner of Seed; subsequent reads use only
// that record. The incident executor must persist/use this snapshot as terms,
// never consult the moving config while progressing an existing incident.
func (a *Admin) SnapshotForIncident(ctx context.Context, incident string) (Policy, error) {
	if !safeID.MatchString(incident) {
		return Policy{}, errInvalid
	}
	stream := "cap-snapshot:" + a.realm + ":" + incident
	read := func() (Policy, error) {
		s, err := a.store.Load(ctx, stream)
		if err != nil {
			return Policy{}, err
		}
		if s.Version != 0 {
			return Policy{}, errState
		}
		return decodePolicy(s.State)
	}
	current, err := read()
	if !errors.Is(err, isolatedlabstore.ErrNotFound) {
		return current, err
	}
	p, err := a.Current(ctx)
	if err != nil {
		return Policy{}, err
	}
	if err = a.seed(ctx, stream, p); err != nil && !errors.Is(err, isolatedlabstore.ErrConflict) {
		return Policy{}, err
	}
	return read()
}

// AuditRecord is a trusted lab backend lookup, not a public HTTP route. The
// event and policy switch were written by the same store transaction.
func (a *Admin) AuditRecord(ctx context.Context, requestID string) (Audit, error) {
	if !safeID.MatchString(requestID) {
		return Audit{}, errInvalid
	}
	e, _, err := a.store.ReadEffect(ctx, a.stream(), a.effect(requestID))
	if err != nil {
		return Audit{}, err
	}
	var v Audit
	if err = json.Unmarshal(e.Evidence, &v); err != nil || v.RequestID != requestID || v.Old.Version != e.ExpectedVersion+1 ||
		v.New.Version != v.Old.Version+1 || v.New.Enabled != v.Old.Enabled || !safeID.MatchString(v.Actor) || v.At.IsZero() {
		return Audit{}, errState
	}
	p, err := decodePolicy(e.NextState)
	if err != nil || p != v.New {
		return Audit{}, errState
	}
	return v, nil
}

func (a *Admin) replay(ctx context.Context, actor, id string, version, next int64) (Policy, error) {
	v, err := a.AuditRecord(ctx, id)
	if err != nil {
		return Policy{}, err
	}
	if v.Actor != actor || v.Old.Version != version || v.New.CapAtoms != next {
		return Policy{}, isolatedlabstore.ErrConflict
	}
	return v.New, nil
}

func (a *Admin) update(ctx context.Context, actor, id string, expected, next int64) (Policy, error) {
	if !safeID.MatchString(actor) || !safeID.MatchString(id) || expected < 1 || expected == math.MaxInt64 || next < 0 || next > Scale {
		return Policy{}, errInvalid
	}
	out, err := a.replay(ctx, actor, id, expected, next)
	if !errors.Is(err, isolatedlabstore.ErrNotFound) {
		return out, err
	}
	old, err := a.Current(ctx)
	if err != nil {
		return Policy{}, err
	}
	if old.Version != expected {
		out, err = a.replay(ctx, actor, id, expected, next)
		if !errors.Is(err, isolatedlabstore.ErrNotFound) {
			return out, err
		}
		return Policy{}, isolatedlabstore.ErrStale
	}
	newPolicy := Policy{Version: expected + 1, Enabled: old.Enabled, CapAtoms: next}
	audit := Audit{RequestID: id, Actor: actor, At: a.now().UTC(), Old: old, New: newPolicy}
	evidence, err := json.Marshal(audit)
	if err != nil {
		return Policy{}, err
	}
	state, err := json.Marshal(newPolicy)
	if err != nil {
		return Policy{}, err
	}
	_, err = a.store.Apply(ctx, isolatedlabstore.Request{Stream: a.stream(), EffectID: a.effect(id), IncidentID: a.stream(),
		Evidence: evidence, ExpectedVersion: expected - 1, NextState: state})
	if errors.Is(err, isolatedlabstore.ErrConflict) || errors.Is(err, isolatedlabstore.ErrStale) {
		out, actual := a.replay(ctx, actor, id, expected, next)
		if !errors.Is(actual, isolatedlabstore.ErrNotFound) {
			return out, actual
		}
	}
	return newPolicy, err
}

type Principal struct {
	Actor string
	Admin bool
}

// Authenticate must inspect the caller identity established by the private
// lab host (e.g. Unix peer/explicit non-browser service credential). Never
// derive Actor or Admin from a client-supplied HTTP role/header.
type Authenticate func(*http.Request) (Principal, bool)

type publicPolicy struct {
	Version int64  `json:"version"`
	Enabled bool   `json:"enabled"`
	CapRate string `json:"capRate"`
}

type edit struct {
	ExpectedVersion int64  `json:"expectedVersion"`
	Rate            string `json:"capRate"`
	ID              string `json:"requestId"`
}

func rateString(v int64) string {
	if v == Scale {
		return "1.00"
	}
	return strings.TrimRight(fmt.Sprintf("0.%08d", v), "0")
}

func parseRate(v string) (int64, error) {
	if !rateForm.MatchString(v) {
		return 0, errInvalid
	}
	if v[0] == '1' {
		return Scale, nil
	}
	if len(v) == 1 {
		return 0, nil
	}
	return strconv.ParseInt(v[2:]+strings.Repeat("0", 10-len(v)), 10, 64)
}

func send(w http.ResponseWriter, p Policy) {
	w.Header().Set("Content-Type", "application/json")
	rate := rateString(p.CapAtoms)
	if strings.HasSuffix(rate, ".") {
		rate += "00"
	} else if len(rate) == 3 {
		rate += "0"
	}
	_ = json.NewEncoder(w).Encode(publicPolicy{p.Version, p.Enabled, rate})
}

// Handler is for a private lab/test listener only; there is deliberately no
// session cookie, browser/Origin support, or CORS. Authentication is injected,
// so nil authenticator always denies without invoking any store method.
func (a *Admin) Handler(auth Authenticate) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != Route {
			http.NotFound(w, r)
			return
		}
		if auth == nil || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Sec-Fetch-Site")) != 0 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		p, ok := auth(r)
		if !ok || !safeID.MatchString(p.Actor) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !p.Admin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var out Policy
		var err error
		switch r.Method {
		case http.MethodGet:
			out, err = a.Current(r.Context())
		case http.MethodPut:
			ct, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if e != nil || ct != "application/json" {
				http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			defer r.Body.Close()
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			var req edit
			if e = decoder.Decode(&req); e != nil || decoder.Decode(new(any)) != io.EOF {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			n, e := parseRate(req.Rate)
			if e != nil {
				http.Error(w, "invalid cap rate", http.StatusBadRequest)
				return
			}
			out, err = a.update(r.Context(), p.Actor, req.ID, req.ExpectedVersion, n)
		default:
			w.Header().Set("Allow", "GET, PUT")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch {
		case err == nil:
			send(w, out)
		case errors.Is(err, errInvalid):
			http.Error(w, "invalid request", http.StatusBadRequest)
		case errors.Is(err, isolatedlabstore.ErrConflict) || errors.Is(err, isolatedlabstore.ErrStale):
			http.Error(w, "configuration conflict", http.StatusConflict)
		default:
			http.Error(w, "configuration unavailable", http.StatusServiceUnavailable)
		}
	})
}

// BridgeHandler authenticates only the registered local lab gateway. The
// caller serves it on a dedicated owner-only Unix socket, never on TCP. The
// gateway supplies the actor from its verified admin session, not the browser.
func (a *Admin) BridgeHandler(serviceToken string) (http.Handler, error) {
	if len(serviceToken) < 32 || len(serviceToken) > 256 || strings.ContainsAny(serviceToken, " \t\r\n") {
		return nil, errInvalid
	}
	expected := []byte("Lab-Service " + serviceToken)
	return a.Handler(func(r *http.Request) (Principal, bool) {
		if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("X-BitDx-Lab-Actor")) != 1 ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), expected) != 1 {
			return Principal{}, false
		}
		actor := r.Header.Get("X-BitDx-Lab-Actor")
		if actor != "admin" {
			return Principal{}, false
		}
		return Principal{Actor: actor, Admin: true}, true
	}), nil
}
