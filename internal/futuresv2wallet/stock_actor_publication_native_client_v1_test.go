package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Synthetic independently distinct TLS identities, only parsed by actual
// constructor. No socket, credentials or native role is provisioned.
func actorNativeTLSFixtureV1(t *testing.T, uri string, seed byte, writer, symbol string) (Config, StockActorNativeTLSIdentityV1) {
	t.Helper()
	cfg := v8ClientFixtureTLS(t)
	caPEM, _ := pem.Decode(cfg.ServerCAPEM)
	ca, e := x509.ParseCertificate(caPEM.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	caKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, 32))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	u, _ := url.Parse(uri)
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(seed)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	kd, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	cfg.WriterCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cfg.WriterKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	cfg.WriterURI = uri
	cfg.Writer = writer
	cfg.Symbol = symbol
	cert, e := tls.X509KeyPair(cfg.WriterCertPEM, cfg.WriterKeyPEM)
	if e != nil || cert.Leaf == nil {
		t.Fatal(e)
	}
	return cfg, StockActorNativeTLSIdentityV1{URI: uri, CertificateSHA256: ownerModeDigestV3(cert.Leaf.Raw), SPKISHA256: ownerModeDigestV3(cert.Leaf.RawSubjectPublicKeyInfo)}
}
func actorNativeClientsFixtureV1(t *testing.T, p StockActorPublicationAdmissionPinV1) (StockActorNativeClientConfigV1, Config) {
	a := p.Expected
	producer, prod := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/actor/producer", 93, a.Head.WriterID, a.Head.Symbol)
	importer, imp := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/actor/importer", 94, a.Head.WriterID, a.Head.Symbol)
	_, writer := actorNativeTLSFixtureV1(t, "spiffe://fixture.local/actor/writer", 95, a.Head.WriterID, a.Head.Symbol)
	prod.Ref, imp.Ref, writer.Ref = a.ProducerRef, a.ReceiptVerifierRef, a.Head.WriterID
	producer.WalletURI = "spiffe://fixture.local/actor/claim-server"
	importer.Origin = "https://127.0.0.1:2"
	importer.WalletURI = "spiffe://fixture.local/actor/import-server"
	return StockActorNativeClientConfigV1{TLS: producer, Pin: p, Producer: prod, Importer: imp, Writer: writer, ServerSPKISHA256: rnTestHash("dedicated claim server")}, importer
}
func actorNativeResponseV1(raw []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}
func TestStockActorNativeFixedClaimAndReceiptV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	prep, claim, in, hpin, env := stockActorPreparedFixtureV1(t, now)
	cfg, importTLS := actorNativeClientsFixtureV1(t, prep.pin)
	token := strings.Repeat("g", 43)
	client, e := NewStockActorNativeClaimClientV1(cfg)
	if e != nil {
		t.Fatal("actual fixed claim constructor", e)
	}
	defer client.Close()
	for _, change := range []func(*StockActorNativeClientConfigV1){func(q *StockActorNativeClientConfigV1) { q.Importer.URI = q.Producer.URI }, func(q *StockActorNativeClientConfigV1) { q.ServerSPKISHA256 = q.Writer.SPKISHA256 }, func(q *StockActorNativeClientConfigV1) { q.TLS.Origin = "https://8.8.8.8:443" }} {
		q := cfg
		change(&q)
		if x, e := NewStockActorNativeClaimClientV1(q); e == nil {
			x.Close()
			t.Fatal("role alias/public origin")
		}
	}
	if x, e := NewStockActorNativeReceiptClientV1(cfg); e == nil {
		x.Close()
		t.Fatal("CLAIM role configured importer")
	}
	calls := 0
	raw := recoveryJSONV3(t, claim)
	client.state.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		q, e := DecodeStockActorPublicationClaimRequestV1(b)
		want, _ := json.Marshal(StockActorPublicationClaimRequestV1{prep.pin.Expected.Head.Symbol, prep.inputs})
		if e != nil || q.Symbol != prep.pin.Expected.Head.Symbol || !bytes.Equal(b, want) || req.URL.Path != StockActorPublicationClaimPathV1 || req.Method != "POST" || req.GetBody != nil || req.Header.Get("Content-Type") != "application/json" || req.Header.Get(StockActorPublicationGrantTokenHeaderV1) != token || req.Header.Get(StockActorPublicationGrantEpochHeaderV1) != "2" || len(req.Header) != 3 {
			t.Fatal("fixed canonical publisher-only request", e, req.Header)
		}
		return actorNativeResponseV1(raw), nil
	})}
	if _, e = client.Claim(t.Context(), prep, strings.Repeat("x", 43)); e == nil || calls != 0 {
		t.Fatal("wrong grant token reached network")
	}
	result, e := client.Claim(t.Context(), prep, token)
	if e != nil || calls != 1 {
		t.Fatal("actual fixed claim fixture", e, calls)
	}
	orig, ok := result.Original()
	if !ok {
		t.Fatal("authenticated original missing")
	}
	got, _, ok := orig.NativeOriginal()
	if !ok || !bytes.Equal(got, raw) {
		t.Fatal("exact original not retained")
	}
	fresh, ok := result.FreshPermit()
	if !ok {
		t.Fatal("genuine synthetic CLAIMED response missing one-use permit")
	}
	if _, ok = fresh.consume(prep.pin, time.Now().UTC().Unix()); !ok {
		t.Fatal("exact fresh permit")
	}
	if _, ok = fresh.consume(prep.pin, time.Now().UTC().Unix()); ok {
		t.Fatal("fresh permit reused")
	}
	copyClient := *client
	if _, e = copyClient.Claim(t.Context(), prep, token); e == nil || calls != 1 {
		t.Fatal("copied client resent native claim")
	}
	replayClient, e := NewStockActorNativeClaimClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer replayClient.Close()
	replay := claim
	replay.Status = "RECONCILE_ONLY"
	replayClient.state.http = &http.Client{Transport: slReadRTV1(func(*http.Request) (*http.Response, error) {
		return actorNativeResponseV1(recoveryJSONV3(t, replay)), nil
	})}
	rr, e := replayClient.Claim(t.Context(), prep, token)
	if e != nil {
		t.Fatal("native original reconciliation", e)
	}
	if _, ok = rr.FreshPermit(); ok {
		t.Fatal("RECONCILE_ONLY broker permit")
	}
	if _, ok = rr.Original(); !ok {
		t.Fatal("actual original lost")
	}
	lost, e := NewStockActorNativeClaimClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer lost.Close()
	unknown := 0
	lost.state.http = &http.Client{Transport: slReadRTV1(func(*http.Request) (*http.Response, error) { unknown++; return nil, errors.New("synthetic lost ACK") })}
	if v, e := lost.Claim(t.Context(), prep, token); e == nil {
		t.Fatal("uncertain native outcome authorized")
	} else if _, ok = v.FreshPermit(); ok {
		t.Fatal("unknown permit")
	}
	if _, e = lost.Claim(t.Context(), prep, token); e == nil || unknown != 1 {
		t.Fatal("unknown auto resend")
	}
	// Synthetic independently signed durable-observation original, not an
	// actual Kafka fetch or native receipt import; prior concrete store test
	// exercised actual file persistence. Current receipt admission is separate.
	a := prep.pin.Expected
	receiptRef := "current-receipt-approval"
	obs := StockActorPublicationReadbackProofV1{1, StockActorPublicationReadbackRoleV1, a.ReceiptVerifierRef, receiptRef, a.ApprovalRef, a.AttemptRef, a.GrantEpoch, a.GrantSHA256, a.Destination, a.ProducerRef, a.ClusterID, a.Topic, 0, 40, claim.KeyOriginal, claim.EventOriginal, claim.HeadersOriginal, now, "durable-observed-original"}
	proof := recoveryJSONV3(t, obs)
	rc := StockActorPublicationReceiptV1{1, StockActorPublicationReceiptRoleV1, a.ReceiptVerifierRef, a.ApprovalRef, a.AttemptRef, receiptRef, a.GrantEpoch, a.GrantSHA256, a.Destination, a.KeySHA256, ownerModeDigestV3(claim.EventOriginal), a.ProducerRef, a.ClusterID, a.Topic, 0, 40, a.KeySHA256, ownerModeDigestV3(claim.EventOriginal), a.HeadersSHA256, ownerModeDigestV3(proof), now, now + 10}
	rcRaw := recoveryJSONV3(t, rc)
	receipt := StockActorPublicationReceiptInputsV1{rcRaw, protectSignV1(32, StockActorPublicationReceiptDomainV1, rcRaw), proof}
	a.Purpose = "RECEIPT"
	a.ClaimApprovalRef = a.ApprovalRef
	a.ApprovalRef = receiptRef
	a.IssuedUnix = now
	a.ReceiptEvidenceSHA256 = ownerModeDigestV3(append(append([]byte(StockActorPublicationReceiptDomainV1), rcRaw...), receipt.ReceiptSignature...))
	a.ReadbackProofSHA256 = ownerModeDigestV3(proof)
	p := prep.pin
	p.Expected = a
	in.ApprovalOriginal = recoveryJSONV3(t, a)
	in.ApprovalSignature = protectSignV1(31, StockActorPublicationAdmissionDomainV1, in.ApprovalOriginal)
	if _, e = PrepareStockActorReceiptImportV1(p, in, hpin, env, StockActorNativeClaimOriginalV1{}, receipt, time.Now().UTC().Unix()); e == nil {
		t.Fatal("raw receipt alone accepted as original claim")
	}
	prepared, e := PrepareStockActorReceiptImportV1(p, in, hpin, env, orig, receipt, time.Now().UTC().Unix())
	if e != nil {
		t.Fatal("separate current signed receipt prepare", e)
	}
	cfg.Pin = p
	cfg.TLS = importTLS
	cfg.ServerSPKISHA256 = rnTestHash("dedicated receipt server")
	importer, e := NewStockActorNativeReceiptClientV1(cfg)
	if e != nil {
		t.Fatal("exact fixed importer", e)
	}
	defer importer.Close()
	if x, e := NewStockActorNativeClaimClientV1(cfg); e == nil {
		x.Close()
		t.Fatal("RECEIPT role configured claim")
	}
	ack := StockActorPublicationAckV1{1, "ACK_RECORDED", a.AttemptRef, a.ClaimApprovalRef, a.ApprovalRef, a.PreviousDispatch + 1, a.KeySHA256, rc.EventSHA256, a.ReceiptEvidenceSHA256, "100"}
	ackRaw := recoveryJSONV3(t, ack)
	// Native claim and receipt import are distinct actual transactions.
	// A syntactically valid ACK echoing the prior claim XID is not proof.
	wrongImporter, e := NewStockActorNativeReceiptClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer wrongImporter.Close()
	badAck := ack
	badAck.AckNativeTxID = claim.ClaimNativeTxID
	wrongImporter.state.http = &http.Client{Transport: slReadRTV1(func(*http.Request) (*http.Response, error) {
		return actorNativeResponseV1(recoveryJSONV3(t, badAck)), nil
	})}
	if v, e := wrongImporter.ImportReceipt(t.Context(), prepared); e == nil {
		t.Fatal("same claim/import transaction ID accepted")
	} else if _, _, ok := v.Original(); ok {
		t.Fatal("wrong ACK observation")
	}
	imports := 0
	importer.state.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		imports++
		b, _ := io.ReadAll(req.Body)
		q, e := DecodeStockActorPublicationReceiptImportRequestV1(b)
		want, _ := json.Marshal(StockActorPublicationReceiptImportRequestV1{a.Head.Symbol, prepared.current.inputs, prepared.inputs})
		if e != nil || q.Symbol != a.Head.Symbol || !bytes.Equal(b, want) || req.URL.Path != StockActorPublicationReceiptImportPathV1 || req.Method != "POST" || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" || req.Header.Get(StockActorPublicationGrantTokenHeaderV1) != "" {
			t.Fatal("fixed independent no-token native importer", e)
		}
		return actorNativeResponseV1(ackRaw), nil
	})}
	observed, e := importer.ImportReceipt(t.Context(), prepared)
	if e != nil || imports != 1 {
		t.Fatal("actual protected importer fixture", e, imports)
	}
	a2, b, ok := observed.Original()
	if !ok || a2 != ack || !bytes.Equal(b, ackRaw) {
		t.Fatal("exact actual native ACK observation only")
	}
	if _, e = importer.ImportReceipt(t.Context(), prepared); e == nil || imports != 1 {
		t.Fatal("importer repeated request")
	}
}
