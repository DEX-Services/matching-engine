package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Exact distinct independently provisioned role. The current scope and
// expected original are fixed (no arbitrary URL, plan lookup or stock/V4
// fallback). The original full proof is retained only for RECOVERY.
type AtomicBI2XFeeV8ClientConfig struct {
	TLS                                                   Config
	ServerSPKISHA256, ReleaseRef, Mode, LeaseSHA256       string
	ReleaseEpoch, WriterGeneration                        int64
	CloseEnabled                                          bool
	ExpectedKind, ExpectedOuterPlanSHA256                 string
	NativePins                                            BI2XFeeNativePinsV8
	AttemptJournal                                        *BI2XFeeAttemptJournalV8
	OriginalPlan                                          []byte
	OriginalProof                                         BI2XFeeNativeProofV8
	OriginalLeaseSHA256                                   string
	OriginalAuthenticationMillis, CurrentLatestExpiryUnix int64
	CurrentCheckpointSigner, RecoverySigner               OwnerFeeSignerPinV1
}

func (AtomicBI2XFeeV8ClientConfig) String() string {
	return "private dedicated BI2X fee V8 role configuration"
}
func (p AtomicBI2XFeeV8ClientConfig) GoString() string           { return p.String() }
func (AtomicBI2XFeeV8ClientConfig) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

type AtomicBI2XFeeV8Client struct {
	base, writer, release, mode, kind, expectedSHA, leaseSHA, writerURI, walletURI string
	clientSPKISHA256, serverSPKISHA256                                             string
	releaseEpoch, generation                                                       int64
	closeEnabled                                                                   bool
	nativePins                                                                     BI2XFeeNativePinsV8
	originalPlan                                                                   []byte
	originalProof                                                                  BI2XFeeNativeProofV8
	originalLeaseSHA                                                               string
	originalAuthMillis, latestExpiry                                               int64
	currentCheckpoint, recovery                                                    OwnerFeeSignerPinV1
	http                                                                           *http.Client
	journal                                                                        *BI2XFeeAttemptJournalV8
}

func v8TransportSignerEmpty(x OwnerFeeSignerPinV1) bool { return x.Ref == "" && len(x.Key) == 0 }
func v8TransportPinsEmpty(p BI2XFeeNativePinsV8) bool {
	return len(p.Owners) == 0 && len(p.Clearing) == 0 && p.HostRef == "" && p.ReaderPolicySHA256 == "" && v8TransportSignerEmpty(p.Policy) && v8TransportSignerEmpty(p.Checkpoint) && v8TransportSignerEmpty(p.Mark) && v8TransportSignerEmpty(p.ReaderIssuer) && v8TransportSignerEmpty(p.Recipients) && v8TransportSignerEmpty(p.Match)
}
func v8TransportProofEmpty(p BI2XFeeNativeProofV8) bool {
	return p.Opening == nil && p.Exit == nil && p.CheckpointBytes == nil && p.CheckpointSignature == nil && p.ReaderLeaseBytes == nil && p.RecipientBytes == nil && p.RecipientSignature == nil
}
func v8TransportOwnPins(p BI2XFeeNativePinsV8, kind string) (BI2XFeeNativePinsV8, bool) {
	var z BI2XFeeNativePinsV8
	if len(p.Owners) == 0 || len(p.Owners) > 65 || len(p.Clearing) > 1 {
		return z, false
	}
	seenRefs, seenKeys := map[string]bool{}, map[string]bool{}
	own := func(x OwnerFeeSignerPinV1) (OwnerFeeSignerPinV1, bool) {
		y, ok := ownBI2XFeeSignerV1(x)
		if !ok || seenRefs[y.Ref] || seenKeys[string(y.Key)] {
			return OwnerFeeSignerPinV1{}, false
		}
		seenRefs[y.Ref], seenKeys[string(y.Key)] = true, true
		return y, true
	}
	var ok bool
	p.Policy, ok = own(p.Policy)
	if !ok {
		return z, false
	}
	p.Checkpoint, ok = own(p.Checkpoint)
	if !ok {
		return z, false
	}
	if kind == "CANCEL" {
		if !v8TransportSignerEmpty(p.Mark) || !v8TransportSignerEmpty(p.ReaderIssuer) || !v8TransportSignerEmpty(p.Recipients) || p.HostRef != "" || p.ReaderPolicySHA256 != "" {
			return z, false
		}
	} else {
		if !ownerModeIDsV3(p.HostRef) || !ownerModeDigestsV3(p.ReaderPolicySHA256) {
			return z, false
		}
		for _, v := range []*OwnerFeeSignerPinV1{&p.Mark, &p.ReaderIssuer, &p.Recipients} {
			*v, ok = own(*v)
			if !ok {
				return z, false
			}
		}
	}
	owners := map[string]OwnerFeeSignerPinV1{}
	for id, x := range p.Owners {
		if !ownerModeIDsV3(id) {
			return z, false
		}
		owners[id], ok = own(x)
		if !ok {
			return z, false
		}
	}
	p.Owners = owners
	if kind == "CLOSE" {
		if len(p.Clearing) != 1 {
			return z, false
		}
		p.Match, ok = own(p.Match)
		if !ok {
			return z, false
		}
		clearing := map[string]OwnerFeeSignerPinV1{}
		for id, x := range p.Clearing {
			if !ownerModeIDsV3(id) || owners[id].Ref != "" {
				return z, false
			}
			clearing[id], ok = own(x)
			if !ok {
				return z, false
			}
		}
		p.Clearing = clearing
	} else if len(p.Clearing) != 0 || !v8TransportSignerEmpty(p.Match) {
		return z, false
	}
	return p, true
}
func equalV8TransportSigner(a, b OwnerFeeSignerPinV1) bool {
	return a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
}
func equalV8TransportNative(a, b BI2XFeeNativePinsV8) bool {
	if a.HostRef != b.HostRef || a.ReaderPolicySHA256 != b.ReaderPolicySHA256 || len(a.Owners) != len(b.Owners) || len(a.Clearing) != len(b.Clearing) {
		return false
	}
	for _, pair := range [][2]OwnerFeeSignerPinV1{{a.Policy, b.Policy}, {a.Checkpoint, b.Checkpoint}, {a.Mark, b.Mark}, {a.ReaderIssuer, b.ReaderIssuer}, {a.Recipients, b.Recipients}, {a.Match, b.Match}} {
		if !equalV8TransportSigner(pair[0], pair[1]) {
			return false
		}
	}
	for id, x := range a.Owners {
		if !equalV8TransportSigner(x, b.Owners[id]) {
			return false
		}
	}
	for id, x := range a.Clearing {
		if !equalV8TransportSigner(x, b.Clearing[id]) {
			return false
		}
	}
	return true
}
func NewAtomicBI2XFeeV8Client(p AtomicBI2XFeeV8ClientConfig) (*AtomicBI2XFeeV8Client, error) {
	fail := ErrAuthority
	raw, ok := strings.CutPrefix(p.TLS.Origin, "https://")
	ap, e := netip.ParseAddrPort(raw)
	if !ok || e != nil || ap.String() != raw || !ap.Addr().Is4() || ap.Port() == 0 || (!ap.Addr().IsPrivate() && !ap.Addr().IsLoopback()) || p.TLS.ServerName != ap.Addr().String() || p.TLS.Symbol != bi2xAtomicSymbol || !writerID.MatchString(p.TLS.Writer) || !ownerModeIDsV3(p.ReleaseRef) || p.ReleaseEpoch < 1 || p.WriterGeneration < 1 || !ownerModeDigestsV3(p.ServerSPKISHA256, p.LeaseSHA256) {
		return nil, fail
	}
	recoveryEmpty := p.OriginalPlan == nil && v8TransportProofEmpty(p.OriginalProof) && p.OriginalLeaseSHA256 == "" && p.OriginalAuthenticationMillis == 0 && p.CurrentLatestExpiryUnix == 0 && v8TransportSignerEmpty(p.CurrentCheckpointSigner) && v8TransportSignerEmpty(p.RecoverySigner)
	if p.Mode == "OPEN" || p.Mode == "EXIT" {
		if !p.AttemptJournal.Matches(p.ReleaseRef, p.TLS.Symbol, p.ReleaseEpoch) {
			return nil, fail
		}
	} else if p.AttemptJournal != nil {
		return nil, fail
	}
	var path string
	switch p.Mode {
	case "PRESTATE":
		path = AtomicBI2XFeeV8PrestatePath
		if p.CloseEnabled || p.ExpectedKind != "" || p.ExpectedOuterPlanSHA256 != "" || !v8TransportPinsEmpty(p.NativePins) || !recoveryEmpty {
			return nil, fail
		}
	case "OPEN", "EXIT", "RECOVERY":
		if !ownerModeDigestsV3(p.ExpectedOuterPlanSHA256) {
			return nil, fail
		}
		switch p.Mode {
		case "OPEN":
			path = AtomicBI2XFeeV8OpenPath
			if p.CloseEnabled || p.ExpectedKind != "OPEN" || !recoveryEmpty {
				return nil, fail
			}
		case "EXIT":
			path = AtomicBI2XFeeV8ExitPath
			if (p.ExpectedKind != "CANCEL" && p.ExpectedKind != "CLOSE") || p.CloseEnabled != (p.ExpectedKind == "CLOSE") || !recoveryEmpty {
				return nil, fail
			}
		case "RECOVERY":
			path = AtomicBI2XFeeV8OriginalPath
			if p.CloseEnabled || (p.ExpectedKind != "OPEN" && p.ExpectedKind != "CANCEL" && p.ExpectedKind != "CLOSE") || !ownerModeDigestsV3(p.OriginalLeaseSHA256) || !bi2xMillisV1(p.OriginalAuthenticationMillis) || p.CurrentLatestExpiryUnix <= time.Now().UTC().Unix() || p.CurrentLatestExpiryUnix > 999999999999 || len(p.OriginalPlan) == 0 || len(p.OriginalPlan) > feeMaxPlanBytesV1 {
				return nil, fail
			}
		}
		p.NativePins, ok = v8TransportOwnPins(p.NativePins, p.ExpectedKind)
		if !ok {
			return nil, fail
		}
		if p.Mode == "RECOVERY" {
			p.CurrentCheckpointSigner, ok = ownBI2XFeeSignerV1(p.CurrentCheckpointSigner)
			if !ok {
				return nil, fail
			}
			p.RecoverySigner, ok = ownBI2XFeeSignerV1(p.RecoverySigner)
			if !ok || p.CurrentCheckpointSigner.Ref == p.RecoverySigner.Ref || bytes.Equal(p.CurrentCheckpointSigner.Key, p.RecoverySigner.Key) {
				return nil, fail
			}
			original := []OwnerFeeSignerPinV1{p.NativePins.Checkpoint, p.NativePins.Policy, p.NativePins.Mark, p.NativePins.ReaderIssuer, p.NativePins.Recipients, p.NativePins.Match}
			for _, x := range p.NativePins.Owners {
				original = append(original, x)
			}
			for _, x := range p.NativePins.Clearing {
				original = append(original, x)
			}
			for j, x := range original {
				if v8TransportSignerEmpty(x) {
					continue
				}
				if x.Ref == p.RecoverySigner.Ref || bytes.Equal(x.Key, p.RecoverySigner.Key) {
					return nil, fail
				}
				sameRef, sameKey := x.Ref == p.CurrentCheckpointSigner.Ref, bytes.Equal(x.Key, p.CurrentCheckpointSigner.Key)
				if (sameRef || sameKey) && !(j == 0 && sameRef && sameKey) {
					return nil, fail
				}
			}
			p.OriginalPlan = bytes.Clone(p.OriginalPlan)
			p.OriginalProof, ok = ownBI2XFeeRecoveryOriginalV8(p.OriginalProof, p.ExpectedKind)
			if !ok || ownerModeDigestV3(p.OriginalPlan) != p.ExpectedOuterPlanSHA256 {
				return nil, fail
			}
			c, _, ok := bi2xFeeRecoveryPlanContextV8(p.OriginalPlan, p.ExpectedKind)
			if !ok || c.release != p.ReleaseRef || c.epoch != p.ReleaseEpoch || c.symbol != p.TLS.Symbol || c.generation > p.WriterGeneration || (c.generation == p.WriterGeneration && c.writer != p.TLS.Writer) {
				return nil, fail
			}
			if _, err := VerifyBI2XFeeNativeProofV8(p.OriginalPlan, p.OriginalProof, p.NativePins, p.OriginalLeaseSHA256, p.ExpectedKind, p.OriginalAuthenticationMillis); err != nil {
				return nil, fail
			}
		}
	default:
		return nil, fail
	}
	target, h, e := privateAuthorityTransportWithPin(p.TLS, path, p.ServerSPKISHA256)
	if e != nil {
		return nil, e
	}
	// Bind the client key used by the actual outbound transport, not only
	// its role-specific URI. Different leaves with the same private key
	// do not create independent TLS principals.
	tr, ok := h.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || len(tr.TLSClientConfig.Certificates) != 1 || tr.TLSClientConfig.Certificates[0].Leaf == nil {
		h.CloseIdleConnections()
		return nil, fail
	}
	clientSPKI := tr.TLSClientConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo
	if len(clientSPKI) == 0 {
		h.CloseIdleConnections()
		return nil, fail
	}
	clientSHA := ownerModeDigestV3(clientSPKI)
	if clientSHA == p.ServerSPKISHA256 {
		h.CloseIdleConnections()
		return nil, fail
	}
	// The independently signed observation traverses the protected recovery
	// listener and its actual separate signer. Only this role's HTTP envelope
	// may be longer; original reads, prestate and writes keep their own bounds.
	if p.Mode == "RECOVERY" {
		tr.ResponseHeaderTimeout = 18 * time.Second
		h.Timeout = 20 * time.Second
	}
	base, ok := strings.CutSuffix(target, path)
	if !ok {
		h.CloseIdleConnections()
		return nil, fail
	}
	return &AtomicBI2XFeeV8Client{base: base, writer: p.TLS.Writer, release: p.ReleaseRef, mode: p.Mode, kind: p.ExpectedKind, expectedSHA: p.ExpectedOuterPlanSHA256, leaseSHA: p.LeaseSHA256, writerURI: p.TLS.WriterURI, walletURI: p.TLS.WalletURI, clientSPKISHA256: clientSHA, serverSPKISHA256: p.ServerSPKISHA256, releaseEpoch: p.ReleaseEpoch, generation: p.WriterGeneration, closeEnabled: p.CloseEnabled, nativePins: p.NativePins, originalPlan: p.OriginalPlan, originalProof: p.OriginalProof, originalLeaseSHA: p.OriginalLeaseSHA256, originalAuthMillis: p.OriginalAuthenticationMillis, latestExpiry: p.CurrentLatestExpiryUnix, currentCheckpoint: p.CurrentCheckpointSigner, recovery: p.RecoverySigner, http: h, journal: p.AttemptJournal}, nil
}
func (c *AtomicBI2XFeeV8Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *AtomicBI2XFeeV8Client) bound(l BI2XFeeRecoveryLeaseV8) bool {
	return c != nil && c.http != nil && l.Matches(bi2xAtomicSymbol, c.writer, c.generation) && l.MatchesCommitment(c.leaseSHA)
}
func (c *AtomicBI2XFeeV8Client) MatchesRole(mode, release, symbol, writer string, epoch, gen int64, leaseSHA string) bool {
	return c != nil && c.http != nil && c.mode == mode && c.release == release && symbol == bi2xAtomicSymbol && c.writer == writer && c.releaseEpoch == epoch && c.generation == gen && c.leaseSHA == leaseSHA
}
func (c *AtomicBI2XFeeV8Client) SeparateRole(d *AtomicBI2XFeeV8Client) bool {
	if c == nil || d == nil || c.http == nil || d.http == nil || c.mode == d.mode || c.base == d.base ||
		c.writerURI == d.writerURI || c.walletURI == d.walletURI || c.writerURI == d.walletURI || c.walletURI == d.writerURI {
		return false
	}
	// A common CA is fine. The exact configured client and server leaf
	// keys at these two dedicated roles must be pairwise distinct.
	keys := []string{c.clientSPKISHA256, c.serverSPKISHA256, d.clientSPKISHA256, d.serverSPKISHA256}
	for i, key := range keys {
		if !ownerModeDigestsV3(key) {
			return false
		}
		for _, prior := range keys[:i] {
			if key == prior {
				return false
			}
		}
	}
	return true
}
func (c *AtomicBI2XFeeV8Client) MatchesAttemptJournal(s *BI2XFeeAttemptJournalV8) bool {
	return c != nil && c.journal != nil && c.journal == s && c.journal.Matches(c.release, bi2xAtomicSymbol, c.releaseEpoch)
}
func (c *AtomicBI2XFeeV8Client) MatchesFreshAuthority(a BI2XFeeFreshAuthorityV8) bool {
	p := a.pin.Head
	mode := "OPEN"
	if a.pin.Kind != "OPEN" {
		mode = "EXIT"
	}
	return a.valid && c.MatchesRole(mode, p.ReleaseRef, p.Symbol, p.WriterID, p.ReleaseEpoch, p.WriterGeneration, p.LeaseSHA256) && c.kind == a.pin.Kind && c.expectedSHA == a.pin.OuterPlanSHA256 && equalV8TransportNative(c.nativePins, a.pin.NativePins)
}
func (c *AtomicBI2XFeeV8Client) MatchesFreshRecovery(a BI2XFeeFreshAuthorityV8) bool {
	p := a.pin.Head
	return a.valid && c.MatchesRole("RECOVERY", p.ReleaseRef, p.Symbol, p.WriterID, p.ReleaseEpoch, p.WriterGeneration, p.LeaseSHA256) && c.kind == a.pin.Kind && c.expectedSHA == a.pin.OuterPlanSHA256 && c.originalLeaseSHA == p.LeaseSHA256 && equalV8TransportNative(c.nativePins, a.pin.NativePins) && equalV8TransportSigner(c.currentCheckpoint, a.pin.NativePins.Checkpoint) && c.recovery.Ref == p.RecoverySignerRef && bytes.Equal(c.recovery.Key, p.RecoverySigner)
}

// Exact final authenticated pending evidence, not merely the same plan and
// independently configured roles. A recovery client is attached after the
// attempt; its retained original authentication clock may not be guessed.
func (c *AtomicBI2XFeeV8Client) MatchesFreshPending(v BI2XFeeFreshPlanV8) bool {
	if !v.valid || !c.MatchesFreshRecovery(v.authority) || c.originalAuthMillis != v.authMillis || !bytes.Equal(c.originalPlan, v.raw) {
		return false
	}
	original, e := json.Marshal(c.originalProof.transportProofV8())
	pending, e2 := json.Marshal(v.proof.transportProofV8())
	return e == nil && e2 == nil && bytes.Equal(original, pending)
}

func (v BI2XFeeNativeProofV8) transportProofV8() AtomicBI2XFeeV8Proof {
	return AtomicBI2XFeeV8Proof{Opening: v.Opening, Exit: v.Exit, CheckpointBytes: v.CheckpointBytes, CheckpointSignature: v.CheckpointSignature, ReaderLeaseBytes: v.ReaderLeaseBytes, RecipientBytes: v.RecipientBytes, RecipientSignature: v.RecipientSignature}
}
func (c *AtomicBI2XFeeV8Client) post(ctx context.Context, l BI2XFeeRecoveryLeaseV8, path string, body []byte, max, replyMax int) ([]byte, error) {
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || len(body) == 0 || len(body) > max {
		return nil, ErrAuthority
	}
	switch c.mode {
	case "OPEN":
		if path != AtomicBI2XFeeV8OpenPath {
			return nil, ErrAuthority
		}
	case "EXIT":
		if path != AtomicBI2XFeeV8ExitPath {
			return nil, ErrAuthority
		}
	case "PRESTATE":
		if path != AtomicBI2XFeeV8PrestatePath {
			return nil, ErrAuthority
		}
	case "RECOVERY":
		if path != AtomicBI2XFeeV8OriginalPath && path != AtomicBI2XFeeV8ObservationPath {
			return nil, ErrAuthority
		}
	default:
		return nil, ErrAuthority
	}
	limit := 5 * time.Second
	if path == AtomicBI2XFeeV8ObservationPath {
		limit = 20 * time.Second
	}
	bounded, stop := context.WithTimeout(ctx, limit)
	defer stop()
	req, e := http.NewRequestWithContext(bounded, http.MethodPost, c.base+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrAuthority
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriterOwnerHeader, l.owner)
	req.Header.Set(WriterEpochHeader, strconv.FormatInt(l.epoch, 10))
	req.Header.Set(WriterTokenHeader, l.token)
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnknown
	}
	defer res.Body.Close()
	mt, params, me := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || me != nil || mt != "application/json" || len(params) != 0 || len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 || res.ContentLength > int64(replyMax) {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, int64(replyMax)+1))
	if e != nil || bounded.Err() != nil || len(raw) == 0 || len(raw) > replyMax || !json.Valid(raw) {
		return nil, ErrUnknown
	}
	return raw, nil
}

// Separate current role only, raw evidence not a current proof by itself.
func (c *AtomicBI2XFeeV8Client) ReadCurrentBI2XFeeV8(ctx context.Context, l BI2XFeeRecoveryLeaseV8) ([]byte, error) {
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || c.mode != "PRESTATE" {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(AtomicBI2XFeeV8PrestateRequest{Symbol: bi2xAtomicSymbol})
	if e != nil {
		return nil, ErrAuthority
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	raw, e := c.post(bounded, l, AtomicBI2XFeeV8PrestatePath, body, 1024, BI2XFeeNativePrestateMaxV8)
	if e != nil {
		return nil, e
	}
	if _, e = DecodeBI2XFeeNativePrestateV8(raw, c.release, c.releaseEpoch, bi2xAtomicSymbol, c.writer, c.generation); e != nil || bounded.Err() != nil {
		return nil, ErrUnknown
	}
	return raw, nil
}

// Full original independent proof at actual current clock. The dedicated
// native executor reauthenticates it and checks native prestate/admission.
// Response is unsigned original bytes only, never an independent success.
func (c *AtomicBI2XFeeV8Client) SubmitBI2XFeeV8(ctx context.Context, l BI2XFeeRecoveryLeaseV8, kind string, plan []byte, proof BI2XFeeNativeProofV8) ([]byte, error) {
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || (c.mode != "OPEN" && c.mode != "EXIT") || kind != c.kind || len(plan) == 0 || len(plan) > feeMaxPlanBytesV1 {
		return nil, ErrAuthority
	}
	plan = bytes.Clone(plan)
	proof, ok := ownBI2XFeeRecoveryOriginalV8(proof, kind)
	if !ok || ownerModeDigestV3(plan) != c.expectedSHA || !c.journal.consume(plan, proof, kind, c.leaseSHA, c.nativePins) {
		return nil, ErrAuthority
	}
	p, _, ok := bi2xFeeRecoveryPlanContextV8(plan, kind)
	if !ok || p.release != c.release || p.epoch != c.releaseEpoch || p.symbol != bi2xAtomicSymbol || p.writer != c.writer || p.generation != c.generation {
		return nil, ErrAuthority
	}
	now := time.Now().UTC().UnixMilli()
	if _, e := VerifyBI2XFeeNativeProofV8(plan, proof, c.nativePins, c.leaseSHA, kind, now); e != nil {
		return nil, ErrAuthority
	}
	expiry := p.expires * 1000
	if kind != "CANCEL" {
		var rc BI2XFeeCurrentRecipientProofV1
		if !ownerModeDecodeV3(proof.RecipientBytes, &rc, ownerFeeCurrentRecipientMaxV1) {
			return nil, ErrAuthority
		}
		expiry = min(expiry, rc.ExpiresUnix*1000)
		if kind == "OPEN" {
			outer, e := DecodeBI2XFeeOpeningPlanV1(plan)
			if e != nil {
				return nil, ErrAuthority
			}
			marked, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
			if e != nil {
				return nil, ErrAuthority
			}
			expiry = min(expiry, marked.Mark.ExpiresMillis)
		} else {
			outer, e := DecodeBI2XFeeExitPlanV1(plan)
			if e != nil {
				return nil, ErrAuthority
			}
			marked, e := DecodeBI2XAtomicExitPlanV1(outer.InnerExitPlan)
			if e != nil || marked.Mark == nil {
				return nil, ErrAuthority
			}
			expiry = min(expiry, marked.Mark.ExpiresMillis)
		}
	}
	if now >= expiry {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(AtomicBI2XFeeV8ExecuteRequest{Symbol: bi2xAtomicSymbol, Kind: kind, Plan: plan, Proof: proof.transportProofV8()})
	if e != nil || len(body) > AtomicBI2XFeeV8RequestMax {
		return nil, ErrAuthority
	}
	bound, stop := context.WithDeadline(ctx, time.UnixMilli(expiry))
	defer stop()
	path := AtomicBI2XFeeV8OpenPath
	if c.mode == "EXIT" {
		path = AtomicBI2XFeeV8ExitPath
	}
	raw, e := c.post(bound, l, path, body, AtomicBI2XFeeV8RequestMax, AtomicBI2XFeeV8OutcomeMax)
	if e != nil {
		return nil, ErrUnknown
	}
	if kind == "CANCEL" {
		_, e = DecodeBI2XFeeNativeOutcomeV8(raw, plan, kind)
	} else {
		r, err := VerifyBI2XFeeCurrentRecipientsV1(plan, proof.RecipientBytes, proof.RecipientSignature, c.nativePins.Recipients, c.leaseSHA, kind, now/1000)
		if err != nil {
			return nil, ErrUnknown
		}
		_, e = DecodeBI2XFeeNativeOutcomeWithRecipientsV8(raw, plan, kind, r)
	}
	if e != nil || bound.Err() != nil {
		return nil, ErrUnknown
	}
	return raw, nil
}

// A single independently configured immutable original; digest alone never
// chooses an arbitrary native plan. This raw reader grants no Book adoption.
func (c *AtomicBI2XFeeV8Client) ReadOriginalBI2XFeeV8(ctx context.Context, l BI2XFeeRecoveryLeaseV8, digest string) ([]byte, error) {
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || c.mode != "RECOVERY" || digest != c.expectedSHA || time.Now().UTC().Unix() >= c.latestExpiry {
		return nil, ErrAuthority
	}
	body, e := json.Marshal(AtomicBI2XFeeV8OriginalRequest{Symbol: bi2xAtomicSymbol, Kind: c.kind, Plan: bytes.Clone(c.originalPlan)})
	if e != nil {
		return nil, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	raw, e := c.post(bound, l, AtomicBI2XFeeV8OriginalPath, body, AtomicBI2XFeeV8RequestMax, BI2XFeeNativeReadMaxV8)
	if e != nil {
		return nil, e
	}
	if _, e = DecodeBI2XFeeNativeReadV8(raw, c.originalPlan, BI2XFeeNativeReadScopeV8{ReleaseRef: c.release, ReleaseEpoch: c.releaseEpoch, Symbol: bi2xAtomicSymbol, WriterID: c.writer, WriterGeneration: c.generation, OuterPlanSHA256: c.expectedSHA, Kind: c.kind}); e != nil || bound.Err() != nil || time.Now().UTC().Unix() >= c.latestExpiry {
		return nil, ErrUnknown
	}
	return raw, nil
}

type AtomicBI2XFeeV8ObservedOriginal struct {
	inputs               BI2XFeeRecoveryInputsV8
	manifest, signature  []byte
	originalSHA, planSHA string
	expires              int64
}

func (v AtomicBI2XFeeV8ObservedOriginal) Evidence() (BI2XFeeRecoveryInputsV8, []byte, []byte, bool) {
	if v.originalSHA == "" || v.expires <= time.Now().UTC().Unix() {
		return BI2XFeeRecoveryInputsV8{}, nil, nil, false
	}
	return v.inputs, bytes.Clone(v.manifest), bytes.Clone(v.signature), true
}
func (v AtomicBI2XFeeV8ObservedOriginal) OriginalSHA256() (string, bool) {
	return v.originalSHA, v.originalSHA != "" && v.expires > time.Now().UTC().Unix()
}
func (c *AtomicBI2XFeeV8Client) ObserveOriginalV8(ctx context.Context, l BI2XFeeRecoveryLeaseV8, p OwnerModeRecoveryPinV3, cpRaw, cpSig []byte) (AtomicBI2XFeeV8ObservedOriginal, error) {
	var z AtomicBI2XFeeV8ObservedOriginal
	if !c.bound(l) || ctx == nil || ctx.Err() != nil || c.mode != "RECOVERY" || len(cpRaw) == 0 || len(cpRaw) > 8192 || len(cpSig) != 64 || len(p.RecoverySigner) != 32 {
		return z, ErrAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	cpRaw, cpSig = bytes.Clone(cpRaw), bytes.Clone(cpSig)
	if p.ReleaseRef != c.release || p.ReleaseEpoch != c.releaseEpoch || p.Symbol != bi2xAtomicSymbol || p.WriterID != c.writer || p.WriterGeneration != c.generation || p.LeaseSHA256 != c.leaseSHA || p.CheckpointSignerRef != c.currentCheckpoint.Ref || p.CheckpointSignerSHA256 != ownerModeDigestV3(c.currentCheckpoint.Key) || p.RecoverySignerRef != c.recovery.Ref || !bytes.Equal(p.RecoverySigner, c.recovery.Key) || p.ExpiresUnix > c.latestExpiry {
		return z, ErrAuthority
	}
	pin := BI2XFeeRecoveryPinV8{Current: p, CurrentCheckpointSigner: c.currentCheckpoint, OriginalPins: c.nativePins, OriginalLeaseSHA256: c.originalLeaseSHA, OriginalAuthenticationMillis: c.originalAuthMillis, OuterPlanSHA256: c.expectedSHA, Kind: c.kind}
	pin, ok := ownBI2XFeeRecoveryPinsV8(pin)
	if !ok {
		return z, ErrAuthority
	}
	cp, ok := bi2xFeeCurrentCheckpointV8(cpRaw, cpSig, pin, time.Now().UTC().Unix())
	if !ok || cp.ExpiresUnix > c.latestExpiry || p.ExpiresUnix <= time.Now().UTC().Unix() {
		return z, ErrAuthority
	}
	proof, ok := ownBI2XFeeRecoveryOriginalV8(c.originalProof, c.kind)
	if !ok {
		return z, ErrAuthority
	}
	body, e := json.Marshal(AtomicBI2XFeeV8ObservationRequest{Symbol: bi2xAtomicSymbol, Kind: c.kind, Plan: bytes.Clone(c.originalPlan), Proof: proof.transportProofV8(), CurrentCheckpointManifest: cpRaw, CurrentCheckpointSignature: cpSig})
	if e != nil || len(body) > AtomicBI2XFeeV8RequestMax {
		return z, ErrAuthority
	}
	bound, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	checked, finish := context.WithDeadline(bound, time.Unix(min(cp.ExpiresUnix, p.ExpiresUnix), 0))
	defer finish()
	raw, e := c.post(checked, l, AtomicBI2XFeeV8ObservationPath, body, AtomicBI2XFeeV8RequestMax, AtomicBI2XFeeV8ObservationReplyMax)
	if e != nil {
		return z, ErrUnknown
	}
	var reply AtomicBI2XFeeV8SignedObservationReply
	if !ownerModeDecodeV3(raw, &reply, AtomicBI2XFeeV8ObservationReplyMax) || len(reply.Reader) == 0 || len(reply.Reader) > BI2XFeeNativeReadMaxV8 || len(reply.Manifest) == 0 || len(reply.Manifest) > 8192 || len(reply.Signature) != 64 {
		return z, ErrUnknown
	}
	in, e := NewBI2XFeeRecoveryInputsV8(pin, proof, c.originalPlan, reply.Manifest, reply.Signature, cpRaw, cpSig, time.Now().UTC().Unix())
	if e != nil {
		return z, ErrUnknown
	}
	v, e := VerifyBI2XFeeRecoveryV8(in, reply.Reader, time.Now().UTC().Unix())
	if e != nil {
		return z, ErrUnknown
	}
	exp, ok := v.ObservationExpiresUnix()
	o, good := v.OriginalOutcome()
	if !ok || !good || checked.Err() != nil || time.Now().UTC().Unix() >= exp {
		return z, ErrUnknown
	}
	return AtomicBI2XFeeV8ObservedOriginal{inputs: in, manifest: bytes.Clone(reply.Manifest), signature: bytes.Clone(reply.Signature), originalSHA: ownerModeDigestV3(o), planSHA: c.expectedSHA, expires: exp}, nil
}

func (v AtomicBI2XFeeV8ObservedOriginal) PlanSHA256() (string, bool) {
	return v.planSHA, v.originalSHA != "" && v.expires > time.Now().UTC().Unix()
}
