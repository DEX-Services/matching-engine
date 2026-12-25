package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func v8ClientFixtureTLS(t *testing.T) Config {
	t.Helper()
	now := time.Now()
	caKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32))
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic V8 CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	uri, _ := url.Parse("spiffe://fixture.local/v8/matcher")
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{92}, 32))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{uri}}
	lder, e := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	kd, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/v8/wallet", WriterURI: uri.String(), Symbol: bi2xAtomicSymbol, Writer: "fixture-writer", ServerCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), WriterCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lder}), WriterKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})}
}
func TestAtomicBI2XFeeV8RoleConstructorNoSocket(t *testing.T) {
	tls := v8ClientFixtureTLS(t)
	p := AtomicBI2XFeeV8ClientConfig{TLS: tls, ServerSPKISHA256: rnTestHash("actual fixture protected server pin"), Mode: "PRESTATE", ReleaseRef: "fixture-release", ReleaseEpoch: 3, WriterGeneration: 4, LeaseSHA256: rnTestHash("fixture exact lease")}
	c, e := NewAtomicBI2XFeeV8Client(p)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if !c.MatchesRole("PRESTATE", p.ReleaseRef, bi2xAtomicSymbol, tls.Writer, p.ReleaseEpoch, p.WriterGeneration, p.LeaseSHA256) {
		t.Fatal("exact private role")
	}
	bad := p
	bad.TLS.Origin = "https://8.8.8.8:1"
	bad.TLS.ServerName = "8.8.8.8"
	if _, e = NewAtomicBI2XFeeV8Client(bad); e == nil {
		t.Fatal("public IP accepted")
	}
	bad = p
	bad.TLS.Origin = "https://localhost:1"
	bad.TLS.ServerName = "localhost"
	if _, e = NewAtomicBI2XFeeV8Client(bad); e == nil {
		t.Fatal("unverified DNS origin accepted")
	}
	bad = p
	bad.ExpectedKind = "OPEN"
	if _, e = NewAtomicBI2XFeeV8Client(bad); e == nil {
		t.Fatal("prestate role mixed execution config")
	}
	bad = p
	bad.TLS.WalletURI = bad.TLS.WriterURI
	if _, e = NewAtomicBI2XFeeV8Client(bad); e == nil {
		t.Fatal("same mTLS role identity")
	}
}
func v8CheckTransportRequest(t *testing.T, r *http.Request, l BI2XFeeRecoveryLeaseV8, path string, body []byte) {
	t.Helper()
	raw, e := io.ReadAll(r.Body)
	if e != nil || r.Method != "POST" || r.URL.Path != path || r.GetBody != nil || len(r.Header.Values(WriterOwnerHeader)) != 1 || r.Header.Get(WriterOwnerHeader) != l.owner || len(r.Header.Values(WriterTokenHeader)) != 1 || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" || r.Header.Get("Authorization") != "" || !bytes.Equal(raw, body) {
		t.Fatal("wrong fixed role request")
	}
}
func TestAtomicBI2XFeeV8TransportOriginalCurrentAndRoleScopes(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	now := time.Now().UTC().Unix()
	f.now = now
	l, e := NewBI2XFeeRecoveryLeaseV8(f.pin.Current.Symbol, f.pin.Current.WriterID, f.pin.Current.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	leaseSHA := ownerModeDigestV3([]byte(l.token))
	f.pin.Current.LeaseSHA256, f.manifest.LeaseSHA256 = leaseSHA, leaseSHA
	f.pin.Current.ExpiresUnix = now + 30
	f.manifest.ObservedUnix, f.manifest.ExpiresUnix = now, now+20
	var cp BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(f.checkpoint, &cp, 8192) {
		t.Fatal("fixture current CP")
	}
	cp.ObservedUnix, cp.ExpiresUnix = now, now+30
	_, currentKey := v8FixtureSigner(74, "current-checkpoint")
	f.checkpoint = v8RawTest(t, cp)
	f.checkpointSignature = v8FixtureSign(currentKey, BI2XFeeCheckpointDomainV8, f.checkpoint)
	raw := v8RawTest(t, f.reader)
	f.manifest.ReaderSHA256 = ownerModeDigestV3(raw)
	manifest := v8RawTest(t, f.manifest)
	signature := v8FixtureSign(f.recoveryKey, BI2XFeeRecoveryDomainV8, manifest)
	cfg := AtomicBI2XFeeV8ClientConfig{TLS: v8ClientFixtureTLS(t), ServerSPKISHA256: rnTestHash("protected fixture peer"), ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, WriterGeneration: cp.WriterGeneration, Mode: "RECOVERY", LeaseSHA256: leaseSHA, ExpectedKind: "CANCEL", ExpectedOuterPlanSHA256: f.pin.OuterPlanSHA256, NativePins: f.pin.OriginalPins, OriginalPlan: f.plan, OriginalProof: f.proof, OriginalLeaseSHA256: f.pin.OriginalLeaseSHA256, OriginalAuthenticationMillis: f.pin.OriginalAuthenticationMillis, CurrentLatestExpiryUnix: now + 30, CurrentCheckpointSigner: f.pin.CurrentCheckpointSigner, RecoverySigner: OwnerFeeSignerPinV1{Ref: f.pin.Current.RecoverySignerRef, Key: f.pin.Current.RecoverySigner}}
	c, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal("actual configured recovery role", e)
	}
	defer c.Close()
	c.http.CloseIdleConnections()
	calls := 0
	path := AtomicBI2XFeeV8OriginalPath
	body := v8RawTest(t, AtomicBI2XFeeV8OriginalRequest{Symbol: bi2xAtomicSymbol, Kind: "CANCEL", Plan: f.plan})
	reply := raw
	c.http = &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		v8CheckTransportRequest(t, r, l, path, body)
		return atomicV3TestResponse(200, reply), nil
	})}
	if _, e = c.ReadOriginalBI2XFeeV8(t.Context(), l, rnTestHash("different original")); e == nil || calls != 0 {
		t.Fatal("generic original lookup")
	}
	if _, e = c.ReadCurrentBI2XFeeV8(t.Context(), l); e == nil || calls != 0 {
		t.Fatal("recovery role exposed prestate")
	}
	if _, e = c.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", f.plan, f.proof); e == nil || calls != 0 {
		t.Fatal("recovery role exposed executor")
	}
	if b, e := c.ReadOriginalBI2XFeeV8(t.Context(), l, f.pin.OuterPlanSHA256); e != nil || !bytes.Equal(b, raw) || calls != 1 {
		t.Fatal("fixed raw original", e)
	}
	path = AtomicBI2XFeeV8ObservationPath
	body = v8RawTest(t, AtomicBI2XFeeV8ObservationRequest{Symbol: bi2xAtomicSymbol, Kind: "CANCEL", Plan: f.plan, Proof: f.proof.transportProofV8(), CurrentCheckpointManifest: f.checkpoint, CurrentCheckpointSignature: f.checkpointSignature})
	reply = v8RawTest(t, AtomicBI2XFeeV8SignedObservationReply{Reader: raw, Manifest: manifest, Signature: signature})
	got, e := c.ObserveOriginalV8(t.Context(), l, f.pin.Current, f.checkpoint, f.checkpointSignature)
	if e != nil || calls != 2 {
		t.Fatal("actual independently signed observation source", e)
	}
	if digest, ok := got.OriginalSHA256(); !ok || digest != f.reader.OutcomeSHA256 {
		t.Fatal("original digest")
	}
	in, _, _, ok := got.Evidence()
	if !ok {
		t.Fatal("signed evidence")
	}
	v, e := VerifyBI2XFeeRecoveryV8(in, raw, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, ok := v.CurrentBook(); !ok {
		t.Fatal("current exact signed original not available")
	}
	bad := f.pin.Current
	bad.CurrentSourceSHA256 = rnTestHash("wrong independently expected source")
	if _, e = c.ObserveOriginalV8(t.Context(), l, bad, f.checkpoint, f.checkpointSignature); e == nil || calls != 2 {
		t.Fatal("wrong independent current pin reached role")
	}
	sig := bytes.Clone(signature)
	sig[0] ^= 1
	reply = v8RawTest(t, AtomicBI2XFeeV8SignedObservationReply{Reader: raw, Manifest: manifest, Signature: sig})
	if _, e = c.ObserveOriginalV8(t.Context(), l, f.pin.Current, f.checkpoint, f.checkpointSignature); e == nil || calls != 3 {
		t.Fatal("unsigned observation accepted")
	}
}
func TestAtomicBI2XFeeV8TransportExecuteAndPrestate(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	now := time.Now().UTC()
	old, e := DecodeBI2XFeeExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	inner, e := DecodeBI2XAtomicExitPlanV1(old.InnerExitPlan)
	if e != nil {
		t.Fatal(e)
	}
	inner.Plan.ObservedUnix = now.Unix() - 1
	inner.Plan.ExpiresUnix = now.Unix() + 20
	old.InnerExitPlan, e = EncodeBI2XAtomicExitPlanV1(inner)
	if e != nil {
		t.Fatal(e)
	}
	old.InnerExitPlanSHA256 = ownerModeDigestV3(old.InnerExitPlan)
	plan, e := EncodeBI2XFeeExitPlanV1(old)
	if e != nil {
		t.Fatal(e)
	}
	cxt, _, ok := bi2xFeeRecoveryPlanContextV8(plan, "CANCEL")
	if !ok {
		t.Fatal("exact plan")
	}
	_, pk := v8FixtureSigner(71, "original-policy")
	_, ownerKey := v8FixtureSigner(72, "original-owner")
	_, ck := v8FixtureSigner(73, "original-checkpoint")
	cp, cs := v8FixtureCP(t, cxt, ck)
	proof := BI2XFeeNativeProofV8{Exit: &OwnerFeeExitProofV1{FirstSignature: v8FixtureSign(ownerKey, BI2XFeeExitDomainV1+"first\n", plan), PolicySignature: v8FixtureSign(pk, BI2XFeeExitDomainV1+"policy\n", plan)}, CheckpointBytes: cp, CheckpointSignature: cs}
	l, e := NewBI2XFeeRecoveryLeaseV8(cxt.symbol, cxt.writer, cxt.generation, strings.Repeat("b", 43))
	if e != nil {
		t.Fatal(e)
	}
	leaseSHA := ownerModeDigestV3([]byte(l.token))
	cfg := AtomicBI2XFeeV8ClientConfig{TLS: v8ClientFixtureTLS(t), ServerSPKISHA256: rnTestHash("fixture peer"), ReleaseRef: cxt.release, ReleaseEpoch: cxt.epoch, WriterGeneration: cxt.generation, Mode: "EXIT", LeaseSHA256: leaseSHA, ExpectedKind: "CANCEL", ExpectedOuterPlanSHA256: ownerModeDigestV3(plan), NativePins: f.pin.OriginalPins}
	v := v8FreshJournalPlan(t, f, plan, proof, leaseSHA, time.Now().UnixMilli())
	head, states := v8SyntheticHeadAndStates(t, v, f)
	journal, pin, roster := v8SyntheticJournal(t, cxt.release, cxt.epoch, head)
	defer roster.Close()
	defer journal.Close()
	cfg.AttemptJournal = journal
	client, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	client.http.CloseIdleConnections()
	calls := 0
	body := v8RawTest(t, AtomicBI2XFeeV8ExecuteRequest{Symbol: bi2xAtomicSymbol, Kind: "CANCEL", Plan: plan, Proof: proof.transportProofV8()})
	client.http = &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		v8CheckTransportRequest(t, r, l, AtomicBI2XFeeV8ExitPath, body)
		return atomicV3TestResponse(500, []byte("{}")), nil
	})}
	bad := proof
	bad.Exit = &OwnerFeeExitProofV1{FirstSignature: bytes.Clone(proof.Exit.FirstSignature), PolicySignature: proof.Exit.PolicySignature}
	bad.Exit.FirstSignature[0] ^= 1
	if _, e = client.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, bad); e == nil || calls != 0 {
		t.Fatal("wrong original signature reached role")
	}
	if _, e = client.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, proof); e == nil || calls != 0 {
		t.Fatal("undurable concrete send")
	}
	if e = journal.Claim(v, states); e != nil {
		t.Fatal("durable claim", e)
	}
	if _, e = client.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, proof); e != ErrUnknown || calls != 1 {
		t.Fatal("exact native attempt unknown", e)
	}
	if _, e = client.ReadOriginalBI2XFeeV8(t.Context(), l, cfg.ExpectedOuterPlanSHA256); e == nil || calls != 1 {
		t.Fatal("executor exposed original role")
	}
	if _, e = client.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, proof); e == nil || calls != 1 {
		t.Fatal("permit replay")
	}
	journal.Close()
	journal, e = OpenBI2XFeeAttemptJournalV8(pin)
	if e != nil {
		t.Fatal(e)
	}
	defer journal.Close()
	if e = journal.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	cfg.AttemptJournal = journal
	restarted, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	restarted.http = client.http
	if _, e = restarted.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, proof); e == nil || calls != 1 {
		t.Fatal("restart resent original")
	}
	cfg.AttemptJournal = nil
	cfg.Mode = "PRESTATE"
	cfg.ExpectedKind, cfg.ExpectedOuterPlanSHA256 = "", ""
	cfg.NativePins = BI2XFeeNativePinsV8{}
	pre, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer pre.Close()
	pre.http.CloseIdleConnections()
	preCalls := 0
	read := BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: cxt.release, ReleaseEpoch: cxt.epoch, Symbol: cxt.symbol, WriterID: cxt.writer, WriterGeneration: cxt.generation, SourceSequence: cxt.sourceSeq, BookSequence: cxt.bookSeq, SourceSHA256: cxt.sourceHash, BookSHA256: cxt.bookHash, SourceBytes: f.reader.PreSourceBytes, BookBytes: f.reader.PreBookBytes}
	reply := v8RawTest(t, read)
	pre.http = &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		preCalls++
		v8CheckTransportRequest(t, r, l, AtomicBI2XFeeV8PrestatePath, v8RawTest(t, AtomicBI2XFeeV8PrestateRequest{Symbol: bi2xAtomicSymbol}))
		return atomicV3TestResponse(200, reply), nil
	})}
	if _, e = pre.ReadCurrentBI2XFeeV8(nil, l); e == nil || preCalls != 0 {
		t.Fatal("nil ctx reached native role")
	}
	if _, e = pre.ReadCurrentBI2XFeeV8(t.Context(), l); e != nil || preCalls != 1 {
		t.Fatal("actual raw current read", e)
	}
	if _, e = pre.SubmitBI2XFeeV8(t.Context(), l, "CANCEL", plan, proof); e == nil || preCalls != 1 {
		t.Fatal("prestate exposed writes")
	}
	read.SourceSHA256 = rnTestHash("wrong raw source")
	reply = v8RawTest(t, read)
	if _, e = pre.ReadCurrentBI2XFeeV8(t.Context(), l); e == nil || preCalls != 2 {
		t.Fatal("wrong native source accepted")
	}
}

func TestAtomicBI2XFeeV8FreshRecoveryExactPendingOriginal(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	c, _, ok := bi2xFeeRecoveryPlanContextV8(f.plan, "CANCEL")
	if !ok {
		t.Fatal("context")
	}
	p := f.pin.Current
	p.CurrentCheckpointRef = c.checkpoint
	p.CurrentSourceSequence, p.CurrentBookSequence = c.sourceSeq, c.bookSeq
	p.CurrentSourceSHA256, p.CurrentBookSHA256 = c.sourceHash, c.bookHash
	p.LeaseSHA256 = f.pin.OriginalLeaseSHA256
	p.CheckpointSignerRef = f.pin.OriginalPins.Checkpoint.Ref
	p.CheckpointSignerSHA256 = ownerModeDigestV3(f.pin.OriginalPins.Checkpoint.Key)
	p.ExpiresUnix = c.expires
	now := c.observed * 1000
	a, e := NewBI2XFeeFreshAuthorityV8(BI2XFeeFreshPinV8{Head: p, NativePins: f.pin.OriginalPins, Kind: "CANCEL", OuterPlanSHA256: f.pin.OuterPlanSHA256}, now)
	if e != nil {
		t.Fatal(e)
	}
	v, e := VerifyBI2XFeeFreshPlanV8(a, f.plan, f.proof, now+1)
	if e != nil {
		t.Fatal(e)
	}
	plan, proof, actual, ok := v.RecoveryOriginalEvidence()
	if !ok || actual != now+1 || !bytes.Equal(plan, f.plan) {
		t.Fatal("actual final original evidence")
	}
	cfg := AtomicBI2XFeeV8ClientConfig{TLS: v8ClientFixtureTLS(t), ServerSPKISHA256: rnTestHash("fixture recovery pin"), ReleaseRef: c.release, ReleaseEpoch: c.epoch, WriterGeneration: c.generation, Mode: "RECOVERY", LeaseSHA256: p.LeaseSHA256, ExpectedKind: "CANCEL", ExpectedOuterPlanSHA256: f.pin.OuterPlanSHA256, NativePins: f.pin.OriginalPins, OriginalPlan: plan, OriginalProof: proof, OriginalLeaseSHA256: p.LeaseSHA256, OriginalAuthenticationMillis: actual, CurrentLatestExpiryUnix: time.Now().UTC().Unix() + 30, CurrentCheckpointSigner: f.pin.OriginalPins.Checkpoint, RecoverySigner: OwnerFeeSignerPinV1{Ref: p.RecoverySignerRef, Key: p.RecoverySigner}}
	current, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer current.Close()
	if !current.MatchesFreshPending(v) {
		t.Fatal("exact actual final original not matched")
	}
	if current.http.Timeout != 20*time.Second || current.http.Transport.(*http.Transport).ResponseHeaderTimeout != 18*time.Second {
		t.Fatal("dedicated observation horizon")
	}
	cfg.OriginalAuthenticationMillis--
	wrongTime, e := NewAtomicBI2XFeeV8Client(cfg)
	if e != nil {
		t.Fatal("otherwise-valid earlier original evidence", e)
	}
	defer wrongTime.Close()
	if !wrongTime.MatchesFreshRecovery(a) || wrongTime.MatchesFreshPending(v) {
		t.Fatal("guessed original authentication time")
	}
	wrongProof := *current
	wrongProof.originalProof, _ = ownBI2XFeeRecoveryOriginalV8(current.originalProof, "CANCEL")
	wrongProof.originalProof.CheckpointSignature[0] ^= 1
	if wrongProof.MatchesFreshPending(v) {
		t.Fatal("different full proof")
	}
	plan[0] ^= 1
	proof.CheckpointSignature[0] ^= 1
	if !current.MatchesFreshPending(v) {
		t.Fatal("retained evidence alias")
	}
	one := &AtomicBI2XFeeV8Client{mode: "PRESTATE", base: "https://127.0.0.1:1", writerURI: "client-a", walletURI: "server-a"}
	two := &AtomicBI2XFeeV8Client{mode: "RECOVERY", base: "https://127.0.0.1:2", writerURI: "client-b", walletURI: "server-b"}
	if !one.SeparateRole(two) {
		t.Fatal("independent distinct roles")
	}
	two.walletURI = one.writerURI
	if one.SeparateRole(two) {
		t.Fatal("client reused as unrelated server")
	}
	two.walletURI = "server-b"
	two.writerURI = one.walletURI
	if one.SeparateRole(two) {
		t.Fatal("server reused as unrelated client")
	}
}
