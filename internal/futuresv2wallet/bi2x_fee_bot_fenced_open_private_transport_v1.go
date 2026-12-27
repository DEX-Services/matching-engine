//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const BI2XFeeBotFencedOpenPrivatePathV8 = "/internal/v8/futures/bi2x/fee/bot/fenced-open"

type BI2XFeeBotFencedOpenPrivateSelectorV8 struct {
	ReleaseRef              string `json:"releaseRef"`
	ReleaseEpoch            int64  `json:"releaseEpoch"`
	Symbol                  string `json:"symbol"`
	RootRef                 string `json:"rootRef"`
	RootAdmissionSHA256     string `json:"rootAdmissionSha256"`
	DurableRootSHA256       string `json:"durableRootSha256"`
	WorkerGeneration        int64  `json:"workerGeneration"`
	WorkerID                string `json:"workerId"`
	WorkerLeaseSHA256       string `json:"workerLeaseSha256"`
	WriterID                string `json:"writerId"`
	WriterGeneration        int64  `json:"writerGeneration"`
	NativeLeaseSHA256       string `json:"nativeLeaseSha256"`
	PlanRef                 string `json:"planRef"`
	OrderID                 string `json:"orderId"`
	IntentSHA256            string `json:"intentSha256"`
	EffectRosterSHA256      string `json:"effectRosterSha256"`
	OuterPlanSHA256         string `json:"outerPlanSha256"`
	C16SHA256               string `json:"c16Sha256"`
	NativeProofSHA256       string `json:"nativeProofSha256"`
	NativeArchiveSHA256     string `json:"nativeArchiveSha256"`
	DispatchAdmissionRef    string `json:"dispatchAdmissionRef"`
	DispatchAdmissionSHA256 string `json:"dispatchAdmissionSha256"`
	CommittedRowSHA256      string `json:"committedRowSha256"`
	AttestationSHA256       string `json:"attestationSha256"`
	RegistrySnapshotSHA256  string `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256 string `json:"registryReadProofSha256"`
	DurableChildClaimSHA256 string `json:"durableChildClaimSha256"`
	CheckpointSHA256        string `json:"checkpointSha256"`
	SourceSHA256            string `json:"sourceSha256"`
	BookSHA256              string `json:"bookSha256"`
	PromotionRef            string `json:"promotionRef"`
	PromotionTransactionID  string `json:"promotionTransactionId"`
	ExpiresMillis           int64  `json:"expiresMillis"`
}

const BI2XFeeBotFencedOpenPrivateSelectorMaxV8 = 8192
const BI2XFeeBotFencedOpenPrivateOriginalMaxV8 = 9 << 20

const bi2xFeeBotFencedAttemptMarkerMaxV8 = 12 << 10

// A process must have these independent fixed recovery pins even on a
// restart. They identify public certificate material only, not a private
// key, token, signed effect, or a second capability to send.
type BI2XFeeBotFencedTransportPinV8 struct {
	URI               string `json:"uri"`
	CertificateSHA256 string `json:"certificateSha256"`
	SPKISHA256        string `json:"spkiSha256"`
}
type BI2XFeeBotFencedAttemptBindingV8 struct {
	StageTransactionID string                         `json:"stageTransactionId"`
	Server             BI2XFeeBotFencedTransportPinV8 `json:"server"`
	Dispatch           BI2XFeeBotFencedTransportPinV8 `json:"dispatch"`
	HistoricalReader   BI2XFeeBotFencedTransportPinV8 `json:"historicalReader"`
	NativeActor        BI2XFeeBotFencedTransportPinV8 `json:"nativeActor"`
}

func (b BI2XFeeBotFencedAttemptBindingV8) validFor(s BI2XFeeBotFencedOpenPrivateSelectorV8) bool {
	if !bi2xFencedXIDV8(b.StageTransactionID) || !bi2xFencedXIDV8(s.PromotionTransactionID) || b.StageTransactionID == s.PromotionTransactionID {
		return false
	}
	uris, certs, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range []BI2XFeeBotFencedTransportPinV8{b.Server, b.Dispatch, b.HistoricalReader, b.NativeActor} {
		if len(p.URI) > 512 || !validIdentityURI(p.URI) || !ownerModeDigestsV3(p.CertificateSHA256, p.SPKISHA256) || uris[p.URI] || certs[p.CertificateSHA256] || keys[p.SPKISHA256] {
			return false
		}
		uris[p.URI], certs[p.CertificateSHA256], keys[p.SPKISHA256] = true, true, true
	}
	return true
}
func (p BI2XFeeBotFencedTransportPinV8) matchesLeaf(x *x509.Certificate) bool {
	if x == nil || !exactIdentity(x, p.URI) || ownerModeDigestV3(x.Raw) != p.CertificateSHA256 {
		return false
	}
	der, err := x509.MarshalPKIXPublicKey(x.PublicKey)
	return err == nil && bytes.Equal(der, x.RawSubjectPublicKeyInfo) && ownerModeDigestV3(der) == p.SPKISHA256
}
func (b BI2XFeeBotFencedAttemptBindingV8) matchesTerminalXID(s BI2XFeeBotFencedOpenPrivateSelectorV8, xid string) bool {
	return bi2xFencedXIDV8(xid) && xid != s.PromotionTransactionID && xid != b.StageTransactionID
}

type bi2xFeeBotFencedAttemptMarkerV8 struct {
	Version  int                                   `json:"version"`
	Kind     string                                `json:"kind"`
	Selector BI2XFeeBotFencedOpenPrivateSelectorV8 `json:"selector"`
	Binding  BI2XFeeBotFencedAttemptBindingV8      `json:"binding"`
}

func bi2xFencedAttemptMarkerBytesV8(s BI2XFeeBotFencedOpenPrivateSelectorV8, b BI2XFeeBotFencedAttemptBindingV8) ([]byte, bool) {
	if !b.validFor(s) {
		return nil, false
	}
	raw, err := json.Marshal(bi2xFeeBotFencedAttemptMarkerV8{1, "BI2X_V8_BOT_FENCED_ATTEMPT_LOCAL", s, b})
	if err != nil || len(raw) == 0 || len(raw) > bi2xFeeBotFencedAttemptMarkerMaxV8 {
		return nil, false
	}
	return raw, true
}

// Independent fixed configuration: no lease token or bearer is sent over
// this private selector-only transport. The protected native actor obtains
// its server-owned exact lease independently. A fresh non-replayed dispatch
// must be explicitly enabled; an open/recovery-only process is not a writer.
type BI2XFeeBotFencedOpenPrivateConfigV8 struct {
	Enabled, AllowFirstAttempt                                                           bool
	TLS                                                                                  Config
	Pins                                                                                 BI2XFeeBotCommittedDispatchPinsV1
	C16Original, OuterPlanOriginal                                                       []byte
	Native                                                                               BI2XFeeBotOpenProofV1
	Committed                                                                            BI2XFeeBotCommittedDispatchProofV1
	PromotionRef, PromotionTransactionID, StageTransactionID                             string
	PromotionExpiresUnix                                                                 int64
	ServerCertificateSHA256, ServerSPKISHA256, ClientCertificateSHA256, ClientSPKISHA256 string
	HistoricalReaderURI, HistoricalReaderCertificateSHA256, HistoricalReaderSPKISHA256   string
	NativeActorURI, NativeActorCertificateSHA256, NativeActorSPKISHA256                  string
	AttemptDirectory                                                                     string
}

func (BI2XFeeBotFencedOpenPrivateConfigV8) String() string {
	return "private fixed BI2X BOT fenced opening configuration"
}
func (c BI2XFeeBotFencedOpenPrivateConfigV8) GoString() string           { return c.String() }
func (BI2XFeeBotFencedOpenPrivateConfigV8) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type bi2xFencedOpenProofConfigV8 struct {
	Pins                                 BI2XFeeBotCommittedDispatchPinsV1
	C16, Outer                           []byte
	Native                               BI2XFeeBotOpenProofV1
	Committed                            BI2XFeeBotCommittedDispatchProofV1
	PromotionRef, PromotionXID, StageXID string
	PromotionExpiresUnix                 int64
}
type BI2XFeeBotFencedOpenPrivateClientV8 struct {
	mu                 sync.Mutex
	closed, used       bool
	allowFirstAttempt  bool
	http               *http.Client
	target, attemptDir string
	proof              bi2xFencedOpenProofConfigV8
	selector           BI2XFeeBotFencedOpenPrivateSelectorV8
	binding            BI2XFeeBotFencedAttemptBindingV8
}

func (*BI2XFeeBotFencedOpenPrivateClientV8) String() string {
	return "private fixed BI2X BOT fenced opening client"
}
func (c *BI2XFeeBotFencedOpenPrivateClientV8) GoString() string { return c.String() }

func bi2xFencedXIDV8(s string) bool {
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n >= 3 && strconv.FormatUint(n, 10) == s
}
func bi2xFencedOwnBoundsV8(v reflect.Value, depth int, budget *int) bool {
	if depth > 20 || *budget < 0 {
		return false
	}
	switch v.Kind() {
	case reflect.Struct:
		for j := 0; j < v.NumField(); j++ {
			if !bi2xFencedOwnBoundsV8(v.Field(j), depth+1, budget) {
				return false
			}
		}
	case reflect.String:
		if v.Len() > 32768 {
			return false
		}
		*budget -= v.Len()
	case reflect.Map:
		if v.Len() > 4096 {
			return false
		}
		i := v.MapRange()
		for i.Next() {
			if !bi2xFencedOwnBoundsV8(i.Key(), depth+1, budget) || !bi2xFencedOwnBoundsV8(i.Value(), depth+1, budget) {
				return false
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			if v.Len() > 20<<20 {
				return false
			}
			*budget -= v.Len()
			return *budget >= 0
		}
		if v.Len() > 4096 {
			return false
		}
		for j := 0; j < v.Len(); j++ {
			if !bi2xFencedOwnBoundsV8(v.Index(j), depth+1, budget) {
				return false
			}
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return bi2xFencedOwnBoundsV8(v.Elem(), depth+1, budget)
		}
	}
	return *budget >= 0
}
func ownBI2XFencedProofConfigV8(p bi2xFencedOpenProofConfigV8) (bi2xFencedOpenProofConfigV8, bool) {
	var z bi2xFencedOpenProofConfigV8
	budget := 40 << 20
	if !bi2xFencedOwnBoundsV8(reflect.ValueOf(p), 0, &budget) || len(p.C16) == 0 || len(p.C16) > 20<<20 || len(p.Outer) == 0 || len(p.Outer) > feeMaxPlanBytesV1 || len(p.Committed.CommittedRowOriginal) > 48<<10 || len(p.Committed.RegistrySnapshotOriginal) > 8<<20 {
		return z, false
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 56<<20 || json.Unmarshal(raw, &z) != nil {
		return bi2xFencedOpenProofConfigV8{}, false
	}
	return z, true
}
func verifyBI2XFencedOpenSelectorAtV8(p bi2xFencedOpenProofConfigV8, now int64) (BI2XFeeBotFencedOpenPrivateSelectorV8, BI2XFeeBotVerifiedRetainedOpenV1, error) {
	var z BI2XFeeBotFencedOpenPrivateSelectorV8
	var none BI2XFeeBotVerifiedRetainedOpenV1
	if !bi2xMillisV1(now) || !bi2xC16IdentifierV1(p.PromotionRef) || !bi2xFencedXIDV8(p.PromotionXID) || !bi2xFencedXIDV8(p.StageXID) || p.PromotionXID == p.StageXID || p.PromotionExpiresUnix <= now/1000 || p.PromotionExpiresUnix > maxBI2XFeeBotUnixV1 {
		return z, none, ErrAuthority
	}
	v, e := verifyBI2XFeeBotCommittedDispatchAttestationAtV1(p.Pins, p.C16, p.Outer, p.Native, p.Committed, now)
	a, o, ok := v.originalsAt(now)
	if e != nil || !ok {
		return z, none, ErrAuthority
	}
	r, e := VerifyBI2XFeeBotRetainedOpenV1(p.Outer, p.Native, p.Pins.Prospective.Candidate.Native, a.NativeLeaseSHA256, now)
	deadline, ok := r.DeadlineMillis()
	if e != nil || !ok {
		return z, none, ErrAuthority
	}
	var row BI2XFeeBotCommittedDispatchRowV1
	var admission BI2XFeeBotDispatchAdmissionV1
	if !ownerModeDecodeV3(o.CommittedRowOriginal, &row, 48<<10) || !ownerModeDecodeV3(row.AdmissionOriginal, &admission, 16384) {
		return z, none, ErrAuthority
	}
	outer, e := DecodeBI2XFeeOpeningPlanV1(p.Outer)
	if e != nil {
		return z, none, ErrAuthority
	}
	inner, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
	if e != nil {
		return z, none, ErrAuthority
	}
	roster, e := json.Marshal(struct {
		Reserve   *OwnerModeEffectV3 `json:"reserve"`
		Fills     []OwnerModeFillV3  `json:"fills"`
		Remainder *OwnerModeEffectV3 `json:"remainder"`
	}{inner.Plan.Reserve, inner.Plan.Fills, inner.Plan.Remainder})
	if e != nil {
		return z, none, ErrAuthority
	}
	deadline = min(deadline, p.PromotionExpiresUnix*1000, a.ExpiresUnix*1000)
	if deadline <= now {
		return z, none, ErrAuthority
	}
	z = BI2XFeeBotFencedOpenPrivateSelectorV8{a.ReleaseRef, a.ReleaseEpoch, a.Symbol, a.RootRef, a.RootAdmissionSHA256, a.DurableRootSHA256, a.WorkerGeneration, a.WorkerID, a.WorkerLeaseSHA256, a.WriterID, a.WriterGeneration, a.NativeLeaseSHA256, a.PlanRef, admission.OrderID, inner.Plan.IntentSHA256, ownerModeDigestV3(roster), a.OuterPlanSHA256, admission.C16SHA256, a.NativeProofSHA256, a.NativeArchiveSHA256, a.DispatchAdmissionRef, a.DispatchAdmissionSHA256, a.CommittedRowSHA256, ownerModeDigestV3(o.AttestationOriginal), a.RegistrySnapshotSHA256, a.RegistryReadProofSHA256, a.DurableChildClaimSHA256, admission.CheckpointSHA256, admission.SourceSHA256, admission.BookSHA256, p.PromotionRef, p.PromotionXID, deadline}
	b, e := json.Marshal(z)
	if e != nil || len(b) > BI2XFeeBotFencedOpenPrivateSelectorMaxV8 {
		return BI2XFeeBotFencedOpenPrivateSelectorV8{}, none, ErrAuthority
	}
	return z, r, nil
}
func NewBI2XFeeBotFencedOpenPrivateClientV8(c BI2XFeeBotFencedOpenPrivateConfigV8) (*BI2XFeeBotFencedOpenPrivateClientV8, error) {
	if !c.Enabled || !c.AllowFirstAttempt {
		return nil, ErrAuthority
	}
	p, ok := ownBI2XFencedProofConfigV8(bi2xFencedOpenProofConfigV8{c.Pins, c.C16Original, c.OuterPlanOriginal, c.Native, c.Committed, c.PromotionRef, c.PromotionTransactionID, c.StageTransactionID, c.PromotionExpiresUnix})
	if !ok {
		return nil, ErrAuthority
	}
	sel, _, e := verifyBI2XFencedOpenSelectorAtV8(p, time.Now().UnixMilli())
	if e != nil {
		return nil, e
	}
	rv, e := newBI2XC16RegistryVerifierV1(p.Pins.Prospective.Candidate.Registry)
	if e != nil {
		return nil, ErrAuthority
	}
	proofKeys := rv.signerSPKI
	for _, k := range []OwnerFeeSignerPinV1{p.Pins.Prospective.Issuer, p.Pins.Attestor} {
		der, e := x509.MarshalPKIXPublicKey(k.Key)
		if e != nil || proofKeys[ownerModeDigestV3(der)] {
			return nil, ErrAuthority
		}
		proofKeys[ownerModeDigestV3(der)] = true
	}
	raw, valid := strings.CutPrefix(c.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !valid || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || c.TLS.ServerName != ap.Addr().String() || c.TLS.Symbol != sel.Symbol || c.TLS.Writer != sel.WriterID {
		return nil, ErrAuthority
	}
	binding := BI2XFeeBotFencedAttemptBindingV8{
		StageTransactionID: p.StageXID,
		Server:             BI2XFeeBotFencedTransportPinV8{c.TLS.WalletURI, c.ServerCertificateSHA256, c.ServerSPKISHA256},
		Dispatch:           BI2XFeeBotFencedTransportPinV8{c.TLS.WriterURI, c.ClientCertificateSHA256, c.ClientSPKISHA256},
		HistoricalReader:   BI2XFeeBotFencedTransportPinV8{c.HistoricalReaderURI, c.HistoricalReaderCertificateSHA256, c.HistoricalReaderSPKISHA256},
		NativeActor:        BI2XFeeBotFencedTransportPinV8{c.NativeActorURI, c.NativeActorCertificateSHA256, c.NativeActorSPKISHA256},
	}
	if !binding.validFor(sel) {
		return nil, ErrAuthority
	}
	for _, pin := range []BI2XFeeBotFencedTransportPinV8{binding.Server, binding.Dispatch, binding.HistoricalReader, binding.NativeActor} {
		if proofKeys[pin.SPKISHA256] {
			return nil, ErrAuthority
		}
	}
	if len(c.TLS.ServerCAPEM) == 0 || len(c.TLS.ServerCAPEM) > 1<<20 || len(c.TLS.WriterCertPEM) == 0 || len(c.TLS.WriterCertPEM) > 128<<10 || len(c.TLS.WriterKeyPEM) == 0 || len(c.TLS.WriterKeyPEM) > 128<<10 {
		return nil, ErrAuthority
	}
	// Validate only the configured already-existing directory. No provisioning.
	dir, d, e := bi2xFencedAttemptRootV8(c.AttemptDirectory)
	if e != nil {
		return nil, e
	}
	dir.Close()
	d.Close()
	c.TLS.ServerCAPEM, c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM = bytes.Clone(c.TLS.ServerCAPEM), bytes.Clone(c.TLS.WriterCertPEM), bytes.Clone(c.TLS.WriterKeyPEM)
	cert, e := tls.X509KeyPair(c.TLS.WriterCertPEM, c.TLS.WriterKeyPEM)
	if e != nil || !binding.Dispatch.matchesLeaf(cert.Leaf) {
		return nil, ErrAuthority
	}
	target, h, e := privateAuthorityTransportWithPin(c.TLS, BI2XFeeBotFencedOpenPrivatePathV8, c.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	tr, ok := h.Transport.(*http.Transport)
	if !ok {
		return nil, ErrAuthority
	}
	prev := tr.TLSClientConfig.VerifyConnection
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || prev == nil || prev(cs) != nil || len(cs.PeerCertificates) == 0 {
			return ErrAuthority
		}
		x := cs.PeerCertificates[0]
		if !binding.Server.matchesLeaf(x) || proofKeys[binding.Server.SPKISHA256] {
			return ErrAuthority
		}
		return nil
	}
	tr.DisableKeepAlives = true
	tr.MaxConnsPerHost = 1
	tr.ResponseHeaderTimeout = 12 * time.Second
	h.Timeout = 14 * time.Second
	return &BI2XFeeBotFencedOpenPrivateClientV8{allowFirstAttempt: true, http: h, target: target, attemptDir: c.AttemptDirectory, proof: p, selector: sel, binding: binding}, nil
}
func (c *BI2XFeeBotFencedOpenPrivateClientV8) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *BI2XFeeBotFencedOpenPrivateClientV8) SelectorV8() (BI2XFeeBotFencedOpenPrivateSelectorV8, bool) {
	if c == nil {
		return BI2XFeeBotFencedOpenPrivateSelectorV8{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selector, !c.closed && c.http != nil && c.selector.PlanRef != ""
}

// The name is derived from immutable release/root/generation, NOT expiry,
// proof digest or a caller path. A different second proof for the same root
// cannot create a second marker. Never remove even a partial/unknown marker.
func bi2xFencedAttemptNameV8(s BI2XFeeBotFencedOpenPrivateSelectorV8) string {
	if !bi2xC16IdentifierV1(s.ReleaseRef) || s.ReleaseEpoch < 1 || s.Symbol != BI2XRegistrySymbolV1 || !bi2xC16IdentifierV1(s.RootRef) || !bi2xC16DigestV1(s.DurableRootSHA256) || s.WorkerGeneration != 1 {
		return ""
	}
	return "bi2x-bot-fenced-" + ownerModeDigestV3([]byte(s.ReleaseRef+"\n"+strconv.FormatInt(s.ReleaseEpoch, 10)+"\n"+s.Symbol+"\n"+s.RootRef+"\n"+strconv.FormatInt(s.WorkerGeneration, 10))) + ".intent"
}
func bi2xFencedAttemptRootV8(dir string) (*os.Root, *os.File, error) {
	if len(dir) == 0 || len(dir) > 4096 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, nil, ErrAuthority
	}
	for p := dir; p != "/"; p = filepath.Dir(p) {
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
			return nil, nil, ErrAuthority
		}
	}
	info, e := os.Lstat(dir)
	if e != nil || info.Mode().Perm() != 0700 {
		return nil, nil, ErrAuthority
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, nil, ErrAuthority
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, nil, ErrAuthority
	}
	d, e := root.Open(".")
	if e != nil {
		root.Close()
		return nil, nil, ErrAuthority
	}
	actual, e := d.Stat()
	if e != nil || !os.SameFile(info, actual) {
		d.Close()
		root.Close()
		return nil, nil, ErrAuthority
	}
	return root, d, nil
}
func bi2xFencedMarkerSameV8(root *os.Root, name string, f *os.File) bool {
	a, e := root.Lstat(name)
	b, e2 := f.Stat()
	if e != nil || e2 != nil || !a.Mode().IsRegular() || a.Mode().Perm() != 0600 || !os.SameFile(a, b) {
		return false
	}
	st, ok := a.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}
func claimBI2XFencedAttemptV8(dir string, s BI2XFeeBotFencedOpenPrivateSelectorV8, b BI2XFeeBotFencedAttemptBindingV8) error {
	name := bi2xFencedAttemptNameV8(s)
	raw, ok := bi2xFencedAttemptMarkerBytesV8(s, b)
	if name == "" || !ok {
		return ErrAuthority
	}
	root, d, e := bi2xFencedAttemptRootV8(dir)
	if e != nil {
		return e
	}
	defer root.Close()
	defer d.Close()
	f, e := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrUnknown
	}
	defer f.Close()
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || !bi2xFencedMarkerSameV8(root, name, f) || f.Sync() != nil || d.Sync() != nil || !bi2xFencedMarkerSameV8(root, name, f) {
		return ErrUnknown
	}
	if !bi2xFencedAttemptDirectorySameV8(dir, d) {
		return ErrUnknown
	}
	return nil
}
func bi2xFencedAttemptDirectorySameV8(dir string, d *os.File) bool {
	current, e := os.Lstat(dir)
	actual, e2 := d.Stat()
	return e == nil && e2 == nil && current.IsDir() && current.Mode().Perm() == 0700 && os.SameFile(current, actual)
}

// Read-only recovery gate. A missing/malformed/symlinked/partial/mismatched
// marker never authorizes a current read or another dispatch.
func VerifyBI2XFeeBotFencedAttemptV8(dir string, s BI2XFeeBotFencedOpenPrivateSelectorV8, b BI2XFeeBotFencedAttemptBindingV8) bool {
	name := bi2xFencedAttemptNameV8(s)
	raw, ok := bi2xFencedAttemptMarkerBytesV8(s, b)
	if name == "" || !ok {
		return false
	}
	root, d, e := bi2xFencedAttemptRootV8(dir)
	if e != nil {
		return false
	}
	defer root.Close()
	defer d.Close()
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	if !bi2xFencedMarkerSameV8(root, name, f) {
		return false
	}
	got, e := io.ReadAll(io.LimitReader(f, bi2xFeeBotFencedAttemptMarkerMaxV8+1))
	return e == nil && bytes.Equal(raw, got) && bi2xFencedMarkerSameV8(root, name, f) && bi2xFencedAttemptDirectorySameV8(dir, d)
}
func (c *BI2XFeeBotFencedOpenPrivateClientV8) DispatchV8(ctx context.Context) (BI2XFeeBotNativeMatchedResultV1, error) {
	var z BI2XFeeBotNativeMatchedResultV1
	if c == nil || ctx == nil || ctx.Err() != nil {
		return z, ErrAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.used || !c.allowFirstAttempt || c.http == nil {
		return z, ErrUnknown
	}
	s, v, e := verifyBI2XFencedOpenSelectorAtV8(c.proof, time.Now().UnixMilli())
	if e != nil || s != c.selector {
		return z, ErrAuthority
	}
	// One attempt consumed before any possible partial marker creation.
	c.used = true
	if e := claimBI2XFencedAttemptV8(c.attemptDir, s, c.binding); e != nil {
		return z, ErrUnknown
	}
	if ctx.Err() != nil || time.Now().UnixMilli() >= s.ExpiresMillis || !VerifyBI2XFeeBotFencedAttemptV8(c.attemptDir, s, c.binding) {
		return z, ErrUnknown
	}
	bound, stop := context.WithDeadline(ctx, time.UnixMilli(s.ExpiresMillis))
	defer stop()
	return c.dispatchClaimedV8(bound, s, v, time.Now)
}
func (c *BI2XFeeBotFencedOpenPrivateClientV8) dispatchClaimedV8(ctx context.Context, s BI2XFeeBotFencedOpenPrivateSelectorV8, v BI2XFeeBotVerifiedRetainedOpenV1, clock func() time.Time) (BI2XFeeBotNativeMatchedResultV1, error) {
	var z BI2XFeeBotNativeMatchedResultV1
	if ctx == nil || ctx.Err() != nil || clock == nil || clock().UnixMilli() >= s.ExpiresMillis || c.http == nil {
		return z, ErrUnknown
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > BI2XFeeBotFencedOpenPrivateSelectorMaxV8 {
		return z, ErrUnknown
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.target, bytes.NewReader(raw))
	if e != nil {
		return z, ErrUnknown
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return z, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > BI2XFeeBotFencedOpenPrivateOriginalMaxV8 {
		return z, ErrUnknown
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, BI2XFeeBotFencedOpenPrivateOriginalMaxV8+1))
	if e != nil || len(b) == 0 || len(b) > BI2XFeeBotFencedOpenPrivateOriginalMaxV8 || ctx.Err() != nil || clock().UnixMilli() >= s.ExpiresMillis {
		return z, ErrUnknown
	}
	m, e := v.MatchNativeReturn(b)
	if e != nil || !c.binding.matchesTerminalXID(s, m.Terminal.TransactionID) || !bi2xFencedTerminalMatchesV8(s, m) || ctx.Err() != nil || clock().UnixMilli() >= s.ExpiresMillis {
		return z, ErrUnknown
	}
	return m, nil
}
func bi2xFencedTerminalMatchesV8(s BI2XFeeBotFencedOpenPrivateSelectorV8, m BI2XFeeBotNativeMatchedResultV1) bool {
	t := m.Terminal
	return len(m.TerminalOriginalBytes) > 0 && t.ReleaseRef == s.ReleaseRef && t.ReleaseEpoch == s.ReleaseEpoch && t.Symbol == s.Symbol && t.RootRef == s.RootRef && t.RootSHA256 == s.RootAdmissionSHA256 && t.DurableRootSHA256 == s.DurableRootSHA256 && t.WorkerGeneration == s.WorkerGeneration && t.WorkerID == s.WorkerID && t.WorkerLeaseSHA256 == s.WorkerLeaseSHA256 && t.WriterID == s.WriterID && t.WriterGeneration == s.WriterGeneration && t.PlanRef == s.PlanRef && t.OrderID == s.OrderID && t.OuterPlanSHA256 == s.OuterPlanSHA256 && t.NativeProofSHA256 == s.NativeProofSHA256 && t.DurableChildClaimSHA256 == s.DurableChildClaimSHA256 && m.ArchiveSHA256 == s.NativeArchiveSHA256 && t.TransactionID != s.PromotionTransactionID
}

// Existing independently configured read-only historical client is bound to
// the exact attempted original, never reused as a writer or a plan alias.
func (c *BI2XFeeBotHistoricalPrivateClientV1) MatchesFencedAttemptV8(s BI2XFeeBotFencedOpenPrivateSelectorV8, b BI2XFeeBotFencedAttemptBindingV8) bool {
	if c == nil || !b.validFor(s) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.http == nil {
		return false
	}
	// This original reader's constructor owns a fixed TLS transport and
	// authenticates its separate server. Bind its actual client cert to
	// this attempt's historical scope, not merely a repeat of its metadata.
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.GetClientCertificate != nil || len(tr.TLSClientConfig.Certificates) != 1 || !b.HistoricalReader.matchesLeaf(tr.TLSClientConfig.Certificates[0].Leaf) {
		return false
	}
	a := c.review.Scope()
	return a.ReleaseRef == s.ReleaseRef && a.ReleaseEpoch == s.ReleaseEpoch && a.Symbol == s.Symbol && a.PlanRef == s.PlanRef && a.OuterPlanSHA256 == s.OuterPlanSHA256 && a.NativeProofSHA256 == s.NativeProofSHA256 && a.RootSHA256 == s.RootAdmissionSHA256 && a.DurableChildClaimSHA256 == s.DurableChildClaimSHA256 && a.ArchiveSHA256 == s.NativeArchiveSHA256 && b.matchesTerminalXID(s, a.TransactionID)
}
func RecoverBI2XFeeBotFencedAttemptV8(ctx context.Context, dir string, s BI2XFeeBotFencedOpenPrivateSelectorV8, b BI2XFeeBotFencedAttemptBindingV8, reader *BI2XFeeBotHistoricalPrivateClientV1) (BI2XFeeBotNativeMatchedResultV1, error) {
	var z BI2XFeeBotNativeMatchedResultV1
	if ctx == nil || ctx.Err() != nil || !VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) || !reader.MatchesFencedAttemptV8(s, b) {
		return z, ErrAuthority
	}
	m, e := reader.ReadAndVerifyHistoricalOriginal(ctx)
	if e != nil || ctx.Err() != nil || !bi2xFencedTerminalMatchesV8(s, m) || !b.matchesTerminalXID(s, m.Terminal.TransactionID) || !VerifyBI2XFeeBotFencedAttemptV8(dir, s, b) {
		return z, ErrUnknown
	}
	return m, nil
}

func (c *BI2XFeeBotFencedOpenPrivateClientV8) AttemptBindingV8(dir string, s BI2XFeeBotFencedOpenPrivateSelectorV8) (BI2XFeeBotFencedAttemptBindingV8, bool) {
	if c == nil {
		return BI2XFeeBotFencedAttemptBindingV8{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.http == nil || c.attemptDir != dir || c.selector != s || !c.binding.validFor(s) {
		return BI2XFeeBotFencedAttemptBindingV8{}, false
	}
	return c.binding, true
}
