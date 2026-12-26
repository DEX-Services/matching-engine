package futuresv2wallet

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type bi2xBotPrivateFixtureV1 struct {
	config BI2XFeeBotHistoricalPrivateClientConfigV1
	raw    []byte
	leaf   *x509.Certificate
}

// Synthetic original receipt/cash/Book from the actual shared archived test
// shape, with fresh independent current review clock for the concrete
// transport. No native data or socket is involved.
func newBI2XBotPrivateFixtureV1(t *testing.T) bi2xBotPrivateFixtureV1 {
	t.Helper()
	seed := newBI2XBotFixtureV1(t, "futures_twap", true, false)
	g := seed.g
	var signedRecipients BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(seed.proof.Native.RecipientBytes, &signedRecipients, ownerFeeCurrentRecipientMaxV1) {
		t.Fatal("signed recipient fixture")
	}
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1, g.ReleaseRef, g.ReleaseEpoch, g.Symbol, 1}
	book := bi2xFeeNativeBookV8{scope, []bi2xFeeNativeBookRowV8{}}
	preBook := v8RawTest(t, book)
	before := bi2xFeeNativeSourceV8{bi2xFeeImageScopeV8: scope, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration,
		SourceSequence: 1, BookSHA256: ownerModeDigestV3(preBook), Custody: []bi2xFeeNativeCustodyV8{{g.OwnerID, g.CustodyRef, g.CustodyVersion, g.CustodySHA256, "100000000", "0"}},
		Identities: []bi2xFeeNativeIdentityV8{}, Orders: []bi2xFeeNativeOrderV8{}, Positions: []bi2xFeeNativeLotV8{},
		FeeRecipients: []bi2xFeeNativeRecipientV8{}, Clearing: []bi2xFeeNativeClearingV8{}, Effects: []bi2xFeeNativeEffectV8{},
		FeePostings: []bi2xFeeNativePostingV8{}, Outcomes: []bi2xFeeNativeOutcomeHeadV8{}, Outbox: []bi2xFeeNativeOutboxV8{}}
	for _, x := range signedRecipients.Recipients {
		before.FeeRecipients = append(before.FeeRecipients, bi2xFeeNativeRecipientV8{x.RecipientID, x.CustodyRef, x.ApprovalRef, x.ApprovalSHA256, x.CreditedRaw, x.CustodyVersion, x.CustodySHA256})
	}
	preSource := v8RawTest(t, before)
	v, r, term, f := bi2xFeeBotZeroReturnWithHeadsFixtureV1(t, preSource, preBook)
	var native BI2XFeeNativeOutcomeV8
	if !rnDecodeV1(r.NativeOutcomeOriginalBytes, &native, 2097152) {
		t.Fatal("exact native outcome")
	}
	var event bi2xFeeBotNativeEventV1
	if !rnDecodeV1(r.NativeEventOriginalBytes, &event, 8192) {
		t.Fatal("exact native event")
	}
	event.DispatchNo = 1
	r.NativeEventOriginalBytes = v8RawTest(t, event)
	term.DispatchNo, term.NativeEventSHA256 = event.DispatchNo, ownerModeDigestV3(r.NativeEventOriginalBytes)
	book.BookSequence = native.BookSequence
	postBook := v8RawTest(t, book)
	after := before
	after.BookSequence, after.SourceSequence, after.BookSHA256 = native.BookSequence, native.SourceSequence, ownerModeDigestV3(postBook)
	after.Custody = []bi2xFeeNativeCustodyV8{{g.OwnerID, g.CustodyRef, term.CustodyVersionAfter, term.CustodyAfterSHA256, "100000000", "0"}}
	after.Identities = []bi2xFeeNativeIdentityV8{{g.OrderID, g.OwnerID, g.ClientID, term.OuterPlanSHA256}}
	after.Outcomes = []bi2xFeeNativeOutcomeHeadV8{{term.OuterPlanSHA256, term.NativeOutcomeSHA256}}
	after.Outbox = []bi2xFeeNativeOutboxV8{{term.OuterPlanSHA256, term.DispatchNo, term.NativeEventSHA256}}
	for _, x := range native.Receipts {
		after.Effects = append(after.Effects, bi2xFeeNativeEffectV8{x.EffectID, x.Role, term.OuterPlanSHA256, x.OriginalSHA256})
		var leg v8NativeLeg
		if json.Unmarshal(x.OriginalBytes, &leg) != nil {
			t.Fatal("stored native leg")
		}
		if leg.Kind == "CANCEL" {
			var order bi2xFeeNativeOrderV8
			if !rnDecodeV1(leg.AfterOrder, &order, 16384) {
				t.Fatal("stored terminal order")
			}
			after.Orders = append(after.Orders, order)
		}
	}
	postSource := v8RawTest(t, after)
	term.PostSourceSHA256, term.PostBookSHA256 = ownerModeDigestV3(postSource), ownerModeDigestV3(postBook)
	r.TerminalOriginalBytes = v8RawTest(t, term)
	termHash, archiveHash := ownerModeDigestV3(r.TerminalOriginalBytes), r.ArchiveSHA256
	pins, a, _ := bi2xFeeBotOriginalReadFixtureV1(t)
	now := time.Now().UTC().Unix()
	a.ApprovedUntilUnix = now + 120
	// A real writer rotation may leave the economics and dispatch unchanged.
	after.WriterID, after.WriterGeneration = a.CurrentWriterID, a.CurrentWriterGeneration
	currentSource, currentBook := v8RawTest(t, after), postBook
	a.CurrentSourceSequence, a.CurrentBookSequence = after.SourceSequence, after.BookSequence
	a.OuterPlanSHA256, a.NativeProofSHA256, a.RootSHA256, a.GrantSHA256 = term.OuterPlanSHA256, term.NativeProofSHA256, term.RootSHA256, term.GrantSHA256
	a.RegistryWindowSHA256, a.DurableChildClaimSHA256, a.TerminalSHA256, a.ArchiveSHA256 = term.RegistryWindowSHA256, term.DurableChildClaimSHA256, termHash, archiveHash
	a.ArchiveObservedMillis, a.NativeOutcomeSHA256, a.NativeEventSHA256 = r.ArchiveObservedMillis, term.NativeOutcomeSHA256, term.NativeEventSHA256
	a.CurrentSourceSHA256, a.CurrentBookSHA256, a.CurrentDispatchSequence = ownerModeDigestV3(currentSource), ownerModeDigestV3(currentBook), term.DispatchNo
	a.RevealExpiredStandingProof = true
	_, cpKey := v8FixtureSigner(48, pins.CurrentCheckpointSigner.Ref)
	cpRaw, cpSig := v8FixtureCP(t, bi2xFeePlanContextV1{release: a.ReleaseRef, symbol: a.Symbol, writer: a.CurrentWriterID, checkpoint: a.CurrentCheckpointRef,
		sourceHash: a.CurrentSourceSHA256, bookHash: a.CurrentBookSHA256, epoch: a.ReleaseEpoch, generation: a.CurrentWriterGeneration,
		sourceSeq: a.CurrentSourceSequence, bookSeq: a.CurrentBookSequence, observed: now - 1, expires: a.ApprovedUntilUnix + 1}, cpKey)
	a.CurrentCheckpointSHA256, a.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(cpRaw), ownerModeDigestV3(cpSig)
	prefix := []bi2xFeeBotActorPrefixV1{{term.DispatchNo, "BOT", term.OuterPlanSHA256, term.NativeEventSHA256, &termHash, &archiveHash}}
	prefixRaw := v8RawTest(t, prefix)
	a.ActorPrefixSHA256 = ownerModeDigestV3(prefixRaw)
	_, reviewer := v8FixtureSigner(47, pins.Reviewer.Ref)
	pins.ApprovalOriginal = v8RawTest(t, a)
	pins.ApprovalSHA256 = ownerModeDigestV3(pins.ApprovalOriginal)
	pins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, pins.ApprovalOriginal)
	read, err := VerifyBI2XFeeBotOriginalReadApprovalV1(pins, now)
	if err != nil {
		t.Fatal(err)
	}
	x := v.Originals()
	evidence := bi2xFeeBotOriginalReadEvidenceV1{Version: 1, Kind: "BI2X_V8_BOT_ORIGINAL_READ", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		ApprovalOriginalBytes: pins.ApprovalOriginal, ApprovalSignature: pins.ApprovalSignature,
		OriginalPlanBytes: x.Outer, OriginalNativeProofBytes: x.NativeProof, RootOriginalBytes: x.Root, RootSignature: x.RootSignature,
		GrantOriginalBytes: x.Grant, GrantSignature: x.GrantSignature, RegistryWindowOriginalBytes: x.RegistryWindow, RegistryWindowSignature: x.RegistrySignature,
		TerminalOriginalBytes: r.TerminalOriginalBytes, NativeOutcomeOriginalBytes: r.NativeOutcomeOriginalBytes, NativeEventOriginalBytes: r.NativeEventOriginalBytes,
		OldCheckpointOriginalBytes: f.proof.Native.CheckpointBytes, OldCheckpointSignature: f.proof.Native.CheckpointSignature, OldWriterLeaseSHA256: f.lease,
		ArchiveSHA256: r.ArchiveSHA256, ArchiveObservedMillis: r.ArchiveObservedMillis, NativeArchiveOriginalBytes: v.NativeArchive(),
		PreSourceBytes: preSource, PreBookBytes: preBook, PostSourceBytes: postSource, PostBookBytes: postBook,
		CurrentCheckpointOriginalBytes: cpRaw, CurrentCheckpointSignature: cpSig, CurrentSourceBytes: currentSource, CurrentBookBytes: currentBook, ActorPrefixOriginalBytes: prefixRaw,
	}
	raw := v8RawTest(t, evidence)
	if _, err = read.MatchHistoricalTerminal(raw, f.pins, now); err != nil {
		t.Fatal("exact historic fixture", err)
	}
	return bi2xBotPrivateTLSFixtureV1(t, pins, f.pins, a, raw)
}

func bi2xBotPrivateTLSFixtureV1(t *testing.T, pins BI2XFeeBotOriginalReadPinsV1, original BI2XFeeBotOpenPinsV1, a BI2XFeeBotOriginalReadApprovalV1, raw []byte) bi2xBotPrivateFixtureV1 {
	t.Helper()
	tc, rid := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x-bot/reader", 93, a.CurrentWriterID, a.Symbol)
	_, wid := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x-bot/native-writer", 94, a.CurrentWriterID, a.Symbol)
	sc, sid := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/bi2x-bot/read-server", 95, a.CurrentWriterID, a.Symbol)
	tc.WalletURI = sid.URI
	leaf, err := tls.X509KeyPair(sc.WriterCertPEM, sc.WriterKeyPEM)
	if err != nil || leaf.Leaf == nil {
		t.Fatal(err)
	}
	return bi2xBotPrivateFixtureV1{BI2XFeeBotHistoricalPrivateClientConfigV1{
		TLS: tc, Review: pins, Original: original, ServerCertificateSHA256: sid.CertificateSHA256, ServerSPKISHA256: sid.SPKISHA256,
		ReaderCertificateSHA256: rid.CertificateSHA256, ReaderSPKISHA256: rid.SPKISHA256, NativeWriterURI: wid.URI, NativeWriterCertificateSHA256: wid.CertificateSHA256, NativeWriterSPKISHA256: wid.SPKISHA256}, raw, leaf.Leaf}
}

func TestBI2XFeeBotHistoricalPrivateExactTwoReadsV1(t *testing.T) {
	f := newBI2XBotPrivateFixtureV1(t)
	c, e := NewBI2XFeeBotHistoricalPrivateClientV1(f.config)
	if e != nil {
		t.Fatal("fixed independent transport constructor", e)
	}
	defer c.Close()
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || !tr.DisableCompression || tr.Proxy != nil || c.http.CheckRedirect == nil {
		t.Fatal("exact private TLS safeguards")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{f.leaf}, VerifiedChains: [][]*x509.Certificate{{f.leaf}}}
	if e = tr.TLSClientConfig.VerifyConnection(state); e != nil {
		t.Fatal("exact synthetic server leaf", e)
	}
	state.Version = tls.VersionTLS12
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("TLS1.2 accepted")
	}
	state.Version = tls.VersionTLS13
	wrong, e := tls.X509KeyPair(f.config.TLS.WriterCertPEM, f.config.TLS.WriterKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	state.PeerCertificates = []*x509.Certificate{wrong.Leaf}
	if tr.TLSClientConfig.VerifyConnection(state) == nil {
		t.Fatal("reader substituted as server")
	}
	// Constructor has owned original pins, signatures, approval and actual PEM.
	f.config.Review.ApprovalOriginal[0] ^= 1
	f.config.Review.ApprovalSignature[0] ^= 1
	f.config.Review.CurrentCheckpointSigner.Key[0] ^= 1
	f.config.Original.RootSigner.Key[0] ^= 1
	for _, k := range f.config.Original.Native.Owners {
		k.Key[0] ^= 1
	}
	f.config.TLS.WriterCertPEM[0] ^= 1
	f.config.TLS.WriterKeyPEM[0] ^= 1
	f.config.TLS.ServerCAPEM[0] ^= 1
	expected := v8RawTest(t, BI2XFeeBotOriginalPrivateRequestV1{c.review.approval.Symbol, c.review.approval.PlanRef, c.review.approvalSHA})
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, e := io.ReadAll(r.Body)
		if e != nil || r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:1"+BI2XFeeBotOriginalPrivatePathV1 || r.GetBody != nil || !bytes.Equal(raw, expected) || r.Header.Get("Content-Type") != "application/json" || len(r.Header) != 1 {
			t.Fatal("unexpected private selector or ambient authority", e)
		}
		return syntheticMixedHTTPReplyV1(f.raw), nil
	})
	v, e := c.ReadAndVerifyHistoricalOriginal(t.Context())
	if e != nil || calls != 2 || v.Terminal.TerminalDisposition != "TERMINAL_ZERO_FILL" || v.Terminal.FilledQtyRaw != 0 || v.Terminal.CanceledQtyRaw <= 0 || len(v.NativeOutcomeOriginalBytes) == 0 || len(v.NativeEventOriginalBytes) == 0 {
		t.Fatal("exact original release-only terminal", e, calls)
	}
}

func TestBI2XFeeBotHistoricalPrivateRoleIsolationV1(t *testing.T) {
	f := newBI2XBotPrivateFixtureV1(t)
	for _, tc := range []struct {
		name string
		edit func(*BI2XFeeBotHistoricalPrivateClientConfigV1)
	}{
		{"reader-key-is-root", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			cfg, id := actorNativeTLSFixtureV1(t, c.TLS.WriterURI, 41, c.TLS.Writer, c.TLS.Symbol)
			cfg.WalletURI = c.TLS.WalletURI
			c.TLS = cfg
			c.ReaderCertificateSHA256 = id.CertificateSHA256
			c.ReaderSPKISHA256 = id.SPKISHA256
		}},
		{"writer-key-is-recipient", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			der, _ := x509.MarshalPKIXPublicKey(c.Original.Native.Recipients.Key)
			c.NativeWriterSPKISHA256 = ownerModeDigestV3(der)
		}},
		{"server-key-is-original-owner", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			for _, p := range c.Original.Native.Owners {
				der, _ := x509.MarshalPKIXPublicKey(p.Key)
				c.ServerSPKISHA256 = ownerModeDigestV3(der)
			}
		}},
		{"writer-reader-uri", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) { c.NativeWriterURI = c.TLS.WriterURI }},
		{"writer-reader-certificate", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			c.NativeWriterCertificateSHA256 = c.ReaderCertificateSHA256
		}},
		{"reviewer-reused-old-root", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) { c.Original.RootSigner = c.Review.Reviewer }},
		{"current-writer-is-stock", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) { c.TLS.Symbol = "BTC-BI2XUSD" }},
		{"public-target", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			c.TLS.Origin = "https://8.8.8.8:443"
			c.TLS.ServerName = "8.8.8.8"
		}},
		{"wrong-grant-original", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) { c.Original.GrantSHA256 = modeFixtureHashV3("9") }},
		{"expired-review-approval", func(c *BI2XFeeBotHistoricalPrivateClientConfigV1) {
			var a BI2XFeeBotOriginalReadApprovalV1
			if json.Unmarshal(c.Review.ApprovalOriginal, &a) != nil {
				t.Fatal("fixture")
			}
			a.ApprovedUntilUnix = time.Now().Unix() - 1
			c.Review.ApprovalOriginal = v8RawTest(t, a)
			c.Review.ApprovalSHA256 = ownerModeDigestV3(c.Review.ApprovalOriginal)
			_, key := v8FixtureSigner(47, c.Review.Reviewer.Ref)
			c.Review.ApprovalSignature = v8FixtureSign(key, BI2XFeeBotOriginalReadDomainV1, c.Review.ApprovalOriginal)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.config
			tc.edit(&cfg)
			if c, e := NewBI2XFeeBotHistoricalPrivateClientV1(cfg); e == nil || c != nil {
				t.Fatal("detached role or scope accepted", e)
			}
		})
	}
}

func TestBI2XFeeBotHistoricalPrivateUnknownHoldsV1(t *testing.T) {
	f := newBI2XBotPrivateFixtureV1(t)
	var h bi2xFeeBotOriginalReadEvidenceV1
	if json.Unmarshal(f.raw, &h) != nil {
		t.Fatal("fixture")
	}
	withoutArchive := h
	withoutArchive.NativeArchiveOriginalBytes = nil
	wrongOriginal := h
	wrongOriginal.NativeOutcomeOriginalBytes = []byte("{}")
	wrongCurrent := h
	wrongCurrent.CurrentSourceBytes = []byte("{}")
	wrongApproval := h
	wrongApproval.ApprovalSignature = bytes.Clone(h.ApprovalSignature)
	wrongApproval.ApprovalSignature[0] ^= 1
	for _, tc := range []struct {
		name          string
		first, second []byte
		calls         int
		failure       bool
		encoding      bool
	}{
		{"byte-changed-second", f.raw, append(bytes.Clone(f.raw), ' '), 2, false, false},
		{"archive-withheld", v8RawTest(t, withoutArchive), nil, 1, false, false},
		{"wrong-native-terminal", v8RawTest(t, wrongOriginal), nil, 1, false, false},
		{"changed-current-custody-source", v8RawTest(t, wrongCurrent), nil, 1, false, false},
		{"other-signed-approval", v8RawTest(t, wrongApproval), nil, 1, false, false},
		{"unavailable-reader", nil, nil, 1, true, false},
		{"encoded-reader", f.raw, nil, 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := NewBI2XFeeBotHistoricalPrivateClientV1(f.config)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			calls := 0
			c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				if tc.failure {
					return nil, errors.New("fixture unavailable")
				}
				raw := tc.first
				if calls == 2 {
					raw = tc.second
				}
				res := syntheticMixedHTTPReplyV1(raw)
				if tc.encoding {
					res.Header.Set("Content-Encoding", "gzip")
				}
				return res, nil
			})
			v, e := c.ReadAndVerifyHistoricalOriginal(t.Context())
			if e != ErrUnknown || calls != tc.calls || len(v.TerminalOriginalBytes) != 0 || len(v.NativeEventOriginalBytes) != 0 {
				t.Fatal("unproved original escaped", e, calls)
			}
		})
	}
}

// Positive counterpart built from the independently reviewed native fee,
// lot, receipt, source/Book and outbox fixture. Only the independent current
// reader clock is real time, so the actual client checks a live challenge.
func TestBI2XFeeBotHistoricalPrivatePositiveFeeAndChildLotV1(t *testing.T) {
	f, v, ret, term, before, beforeBook, post := bi2xBotPositiveTerminalNativeV1(t)
	if got, err := v.MatchNativeReturn(v8RawTest(t, ret)); err != nil || got.Terminal.TerminalDisposition != "TERMINAL_WITH_FILL" ||
		len(got.Terminal.Lots) != 1 || got.Terminal.FilledQtyRaw != term.FilledQtyRaw || got.Terminal.ActualTakerFeeRaw != term.ActualTakerFeeRaw {
		t.Fatal("exact positive native return", err)
	}
	preRaw, preBookRaw := v8RawTest(t, before), v8RawTest(t, beforeBook)
	postBook := bi2xFeeNativeBookV8{post.bi2xFeeImageScopeV8, []bi2xFeeNativeBookRowV8{}}
	postRaw, postBookRaw := v8RawTest(t, post), v8RawTest(t, postBook)
	pins, a, _ := bi2xFeeBotOriginalReadFixtureV1(t)
	now := time.Now().UTC().Unix()
	a.ApprovedUntilUnix = now + 120
	a.OuterPlanSHA256, a.NativeProofSHA256, a.RootSHA256, a.GrantSHA256 = term.OuterPlanSHA256, term.NativeProofSHA256, term.RootSHA256, term.GrantSHA256
	a.RegistryWindowSHA256, a.DurableChildClaimSHA256, a.ArchiveSHA256 = term.RegistryWindowSHA256, term.DurableChildClaimSHA256, ret.ArchiveSHA256
	a.TransactionID, a.ArchiveObservedMillis, a.NativeOutcomeSHA256, a.NativeEventSHA256 = term.TransactionID, ret.ArchiveObservedMillis, term.NativeOutcomeSHA256, term.NativeEventSHA256
	a.CurrentSourceSequence, a.CurrentBookSequence, a.CurrentDispatchSequence = post.SourceSequence, post.BookSequence, term.DispatchNo
	a.RevealExpiredStandingProof = true
	current := post
	current.WriterID, current.WriterGeneration = a.CurrentWriterID, a.CurrentWriterGeneration
	currentRaw, currentBookRaw := v8RawTest(t, current), postBookRaw
	a.CurrentSourceSHA256, a.CurrentBookSHA256 = ownerModeDigestV3(currentRaw), ownerModeDigestV3(currentBookRaw)
	_, cpKey := v8FixtureSigner(48, pins.CurrentCheckpointSigner.Ref)
	_, reviewer := v8FixtureSigner(47, pins.Reviewer.Ref)
	x := v.Originals()
	rawEvidence := bi2xFeeBotOriginalReadEvidenceV1{Version: 1, Kind: "BI2X_V8_BOT_ORIGINAL_READ", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		OriginalPlanBytes: x.Outer, OriginalNativeProofBytes: x.NativeProof, RootOriginalBytes: x.Root, RootSignature: x.RootSignature,
		GrantOriginalBytes: x.Grant, GrantSignature: x.GrantSignature, RegistryWindowOriginalBytes: x.RegistryWindow, RegistryWindowSignature: x.RegistrySignature,
		NativeOutcomeOriginalBytes: ret.NativeOutcomeOriginalBytes, NativeEventOriginalBytes: ret.NativeEventOriginalBytes,
		OldCheckpointOriginalBytes: f.proof.Native.CheckpointBytes, OldCheckpointSignature: f.proof.Native.CheckpointSignature, OldWriterLeaseSHA256: f.lease,
		ArchiveSHA256: ret.ArchiveSHA256, ArchiveObservedMillis: ret.ArchiveObservedMillis, NativeArchiveOriginalBytes: v.NativeArchive(),
		PreSourceBytes: preRaw, PreBookBytes: preBookRaw, PostSourceBytes: postRaw, PostBookBytes: postBookRaw,
		CurrentSourceBytes: currentRaw, CurrentBookBytes: currentBookRaw}
	bind := func(approval BI2XFeeBotOriginalReadApprovalV1, actor BI2XFeeBotNativeTerminalV1, e bi2xFeeBotOriginalReadEvidenceV1) (BI2XFeeBotVerifiedOriginalReadV1, []byte) {
		t.Helper()
		pins := pins
		e.TerminalOriginalBytes = v8RawTest(t, actor)
		approval.TerminalSHA256 = ownerModeDigestV3(e.TerminalOriginalBytes)
		old := before.Outbox[0]
		e.ActorPrefixOriginalBytes = v8RawTest(t, []bi2xFeeBotActorPrefixV1{
			{old.DispatchNo, "OWNER", old.OuterPlanSHA256, old.EventSHA256, nil, nil},
			{actor.DispatchNo, "BOT", actor.OuterPlanSHA256, actor.NativeEventSHA256, &approval.TerminalSHA256, &approval.ArchiveSHA256},
		})
		approval.ActorPrefixSHA256 = ownerModeDigestV3(e.ActorPrefixOriginalBytes)
		approval.CurrentSourceSHA256 = ownerModeDigestV3(e.CurrentSourceBytes)
		e.CurrentCheckpointOriginalBytes, e.CurrentCheckpointSignature = v8FixtureCP(t, bi2xFeePlanContextV1{
			release: approval.ReleaseRef, symbol: approval.Symbol, writer: approval.CurrentWriterID, checkpoint: approval.CurrentCheckpointRef,
			sourceHash: approval.CurrentSourceSHA256, bookHash: approval.CurrentBookSHA256, epoch: approval.ReleaseEpoch, generation: approval.CurrentWriterGeneration,
			sourceSeq: approval.CurrentSourceSequence, bookSeq: approval.CurrentBookSequence, observed: now - 1, expires: approval.ApprovedUntilUnix + 1,
		}, cpKey)
		approval.CurrentCheckpointSHA256, approval.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(e.CurrentCheckpointOriginalBytes), ownerModeDigestV3(e.CurrentCheckpointSignature)
		pins.ApprovalOriginal = v8RawTest(t, approval)
		pins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, pins.ApprovalOriginal)
		pins.ApprovalSHA256 = ownerModeDigestV3(pins.ApprovalOriginal)
		e.ApprovalOriginalBytes, e.ApprovalSignature = pins.ApprovalOriginal, pins.ApprovalSignature
		read, err := VerifyBI2XFeeBotOriginalReadApprovalV1(pins, now)
		if err != nil {
			t.Fatal("signed real-shaped current original challenge", err)
		}
		return read, v8RawTest(t, e)
	}
	read, raw := bind(a, term, rawEvidence)

	got, err := read.MatchHistoricalTerminal(raw, f.pins, now)
	if err != nil || got.Terminal.ActualTakerFeeRaw <= 0 || len(got.Terminal.Lots) != 1 {
		t.Fatal("positive historic source fixture", err)
	}
	pins.ApprovalOriginal = bytes.Clone(read.approvalRaw)
	pins.ApprovalSignature = bytes.Clone(read.approvalSig)
	pins.ApprovalSHA256 = read.approvalSHA
	tf := bi2xBotPrivateTLSFixtureV1(t, pins, f.pins, read.Scope(), raw)
	c, err := NewBI2XFeeBotHistoricalPrivateClientV1(tf.config)
	if err != nil {
		t.Fatal("actual positive historical client", err)
	}
	defer c.Close()
	calls := 0
	c.http.Transport = atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		b, e := io.ReadAll(r.Body)
		expected := v8RawTest(t, BI2XFeeBotOriginalPrivateRequestV1{read.approval.Symbol, read.approval.PlanRef, read.approvalSHA})
		if e != nil || r.Method != http.MethodPost || r.URL.String() != "https://127.0.0.1:1"+BI2XFeeBotOriginalPrivatePathV1 || r.GetBody != nil || !bytes.Equal(b, expected) || r.Header.Get("Content-Type") != "application/json" || len(r.Header) != 1 {
			t.Fatal("positive fixture selector", e)
		}
		return syntheticMixedHTTPReplyV1(tf.raw), nil
	})
	matched, err := c.ReadAndVerifyHistoricalOriginal(t.Context())
	if err != nil || calls != 2 || matched.Terminal.TerminalDisposition != "TERMINAL_WITH_FILL" || matched.Terminal.FilledQtyRaw != term.FilledQtyRaw || matched.Terminal.CanceledQtyRaw != term.CanceledQtyRaw ||
		matched.Terminal.ActualTakerFeeRaw != term.ActualTakerFeeRaw || len(matched.Terminal.Lots) != 1 || matched.Terminal.Lots[0].QtyRaw != matched.Terminal.FilledQtyRaw ||
		!bytes.Equal(matched.TerminalOriginalBytes, got.TerminalOriginalBytes) || !bytes.Equal(matched.NativeOutcomeOriginalBytes, got.NativeOutcomeOriginalBytes) || !bytes.Equal(matched.NativeEventOriginalBytes, got.NativeEventOriginalBytes) {
		t.Fatal("actual two-read positive receipt, fee or child lot mismatch", calls, err)
	}
}
