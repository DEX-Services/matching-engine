//go:build linux || darwin

package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/protocol"
	fetchAPI "github.com/segmentio/kafka-go/protocol/fetch"
	metadataAPI "github.com/segmentio/kafka-go/protocol/metadata"
	produceAPI "github.com/segmentio/kafka-go/protocol/produce"
)

type syntheticActorBrokerRTV1 func(context.Context, net.Addr, kafka.Request) (kafka.Response, error)

func (f syntheticActorBrokerRTV1) RoundTrip(ctx context.Context, addr net.Addr, req kafka.Request) (kafka.Response, error) {
	return f(ctx, addr, req)
}

// Single source composition fixture: actual fixed native clients, actual
// actor secure broker adapter methods through local protocol-level fake
// RoundTrippers, actual owner-private file fsync/reopen, independently
// signed synthetic receipt admission, and synthetic native ACK replay.
// No actual socket, native service, Kafka broker or durable native cursor.
func TestStockActorPublicationCompositionUnknownAndReconcileV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	prep, claim, in, hpin, env := stockActorPreparedFixtureV1(t, now)
	a := prep.pin.Expected
	cfg, importTLS := actorNativeClientsFixtureV1(t, prep.pin)
	token := strings.Repeat("g", 43)
	claimClient, e := NewStockActorNativeClaimClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer claimClient.Close()
	nativeClaims := 0
	claimClient.state.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		nativeClaims++
		if req.URL.Path != StockActorPublicationClaimPathV1 || req.Header.Get(StockActorPublicationGrantTokenHeaderV1) != token {
			t.Fatal("fixed publisher role")
		}
		return actorNativeResponseV1(recoveryJSONV3(t, claim)), nil
	})}
	result, e := claimClient.Claim(t.Context(), prep, token)
	if e != nil {
		t.Fatal(e)
	}
	fresh, ok := result.FreshPermit()
	if !ok {
		t.Fatal("no actual trusted fresh synthetic claim reply")
	}
	// Construct real secure broker sessions with synthetic distinct principal
	// config, replace only the transport boundary BEFORE first request.
	ca := v8ClientFixtureTLS(t).ServerCAPEM
	prodCred := SecureKafkaCredentials{ServerCAPEM: ca, SCRAMUser: "actor-test-producer", SCRAMPassword: "synthetic-only"}
	obsCred := SecureKafkaCredentials{ServerCAPEM: ca, SCRAMUser: "actor-test-observer", SCRAMPassword: "synthetic-only"}
	prodID, e := stockActorKafkaPrincipalV1(prodCred)
	if e != nil {
		t.Fatal(e)
	}
	obsID, e := stockActorKafkaPrincipalV1(obsCred)
	if e != nil {
		t.Fatal(e)
	}
	prodPin, obsPin := StockActorKafkaPrincipalPinV1{a.ProducerRef, prodID}, StockActorKafkaPrincipalPinV1{a.ReceiptVerifierRef, obsID}
	target := StockActorKafkaTargetV1{Bootstrap: "synthetic-broker.example.net:9093", ClusterID: a.ClusterID, Topic: a.Topic, Destination: a.Destination, Brokers: []string{"synthetic-broker.example.net:9093"}, MinInSync: 1}
	producer, e := NewSecureStockActorPublicationProducerV1(target, prep.pin, prodPin, obsPin, prodCred)
	if e != nil {
		t.Fatal("actual secure actor constructor", e)
	}
	defer producer.Close()
	metadata := func(req *metadataAPI.Request) (kafka.Response, error) {
		if len(req.TopicNames) != 1 || req.TopicNames[0] != target.Topic {
			t.Fatal("wrong topic metadata")
		}
		return &metadataAPI.Response{ClusterID: target.ClusterID, ControllerID: 1, Brokers: []metadataAPI.ResponseBroker{{NodeID: 1, Host: "synthetic-broker.example.net", Port: 9093}}, Topics: []metadataAPI.ResponseTopic{{Name: target.Topic, Partitions: []metadataAPI.ResponsePartition{{PartitionIndex: 0, LeaderID: 1, ReplicaNodes: []int32{1}, IsrNodes: []int32{1}}}}}}, nil
	}
	var storedKey, storedValue []byte
	var storedHeaders []kafka.Header
	produces := 0
	const offset int64 = 40
	producer.s.client.Transport = syntheticActorBrokerRTV1(func(_ context.Context, _ net.Addr, msg kafka.Request) (kafka.Response, error) {
		switch q := msg.(type) {
		case *metadataAPI.Request:
			return metadata(q)
		case *produceAPI.Request:
			produces++
			if q.Acks != int16(kafka.RequireAll) || len(q.Topics) != 1 || q.Topics[0].Topic != target.Topic || len(q.Topics[0].Partitions) != 1 || q.Topics[0].Partitions[0].Partition != 0 {
				t.Fatal("actor require-all exact partition")
			}
			reader := q.Topics[0].Partitions[0].RecordSet.Records
			r, e := reader.ReadRecord()
			if e != nil || r == nil {
				t.Fatal("missing actor record", e)
			}
			storedKey, e = io.ReadAll(r.Key)
			if e != nil {
				t.Fatal(e)
			}
			storedValue, e = io.ReadAll(r.Value)
			if e != nil {
				t.Fatal(e)
			}
			for _, h := range r.Headers {
				storedHeaders = append(storedHeaders, kafka.Header{Key: h.Key, Value: bytes.Clone(h.Value)})
			}
			if _, e = reader.ReadRecord(); e != io.EOF {
				t.Fatal("more than one broker record", e)
			}
			if !bytes.Equal(storedKey, claim.KeyOriginal) || !bytes.Equal(storedValue, claim.EventOriginal) {
				t.Fatal("raw actor payload changed")
			}
			// Simulated append committed, acknowledgement lost. No producer locator
			// may be promoted; separate observer later discovers exact test offset.
			return nil, errors.New("synthetic broker acknowledgement lost after append")
		default:
			t.Fatal("unexpected producer protocol request", msg)
			return nil, ErrUnknown
		}
	})
	if at, e := producer.Produce(t.Context(), fresh); e == nil || at != (KafkaPublicationLocator{}) {
		t.Fatal("unknown send became receipt/locator")
	}
	if _, e = producer.Produce(t.Context(), fresh); e == nil || produces != 1 {
		t.Fatal("unknown broker send retried")
	}
	// New protected client with the same exact approval only gets native
	// original RECONCILE_ONLY; cannot create a new broker send permit.
	reconcile, e := NewStockActorNativeClaimClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer reconcile.Close()
	prior := claim
	prior.Status = "RECONCILE_ONLY"
	reconcile.state.http = &http.Client{Transport: slReadRTV1(func(*http.Request) (*http.Response, error) {
		nativeClaims++
		return actorNativeResponseV1(recoveryJSONV3(t, prior)), nil
	})}
	reread, e := reconcile.Claim(t.Context(), prep, token)
	if e != nil || nativeClaims != 2 {
		t.Fatal("exact native original reconcile", e)
	}
	if _, ok = reread.FreshPermit(); ok {
		t.Fatal("RECONCILE_ONLY resent broker event")
	}
	original, ok := reread.Original()
	if !ok {
		t.Fatal("actual synthetic original opaque")
	}
	claimRaw, _, ok := original.NativeOriginal()
	if !ok {
		t.Fatal("original bytes missing")
	}
	// Independently pre-admitted exact observer scope + actual temp inode.
	approval := []byte(`{"synthetic":"independent observation approval"}`)
	scope := StockActorObservationScopeV1{Version: 1, StoreObservationRef: "durable-composition-observation", IndependentObservationApprovalRef: "independent-composition-observe", IndependentObservationApprovalSHA256: ownerModeDigestV3(approval), ClaimOriginalSHA256: ownerModeDigestV3(claimRaw), PublicationApprovalRef: a.ApprovalRef, AttemptRef: a.AttemptRef, ClaimNativeTxID: claim.ClaimNativeTxID, ReceiptApprovalRef: "composition-receipt-approval", ClaimedUnix: claim.ClaimedUnix, ObserveExpiresUnix: now + 8, ReceiptExpiresUnix: now + 10, GrantEpoch: a.GrantEpoch, GrantSHA256: a.GrantSHA256, Destination: a.Destination, ProducerRef: a.ProducerRef, VerifierRef: a.ReceiptVerifierRef, VerifierKeySHA256: a.ReceiptVerifierKeySHA256, ClusterID: a.ClusterID, Topic: a.Topic, Partition: 0, KeySHA256: a.KeySHA256, EventSHA256: ownerModeDigestV3(claim.EventOriginal), HeadersSHA256: a.HeadersSHA256}
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	header := recoveryJSONV3(t, scope)
	path := filepath.Join(dir, stockActorObservationFileV1)
	if e = os.WriteFile(path, append(bytes.Clone(header), '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	storePin := StockActorObservationStorePinV1{dir, ownerModeDigestV3(header), uint64(st.Dev), uint64(st.Ino), scope}
	store, e := OpenStockActorObservationStoreV1(storePin)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	vkey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))
	observer, e := NewSecureStockActorPublicationObserverV1(target, original, scope, approval, prodPin, obsPin, obsCred, vkey, store)
	if e != nil {
		t.Fatal("actual independent observer constructor", e)
	}
	defer observer.Close()
	fetches := 0
	observer.s.client.Transport = syntheticActorBrokerRTV1(func(_ context.Context, _ net.Addr, msg kafka.Request) (kafka.Response, error) {
		switch q := msg.(type) {
		case *metadataAPI.Request:
			return metadata(q)
		case *fetchAPI.Request:
			fetches++
			if q.IsolationLevel != int8(kafka.ReadCommitted) || len(q.Topics) != 1 || q.Topics[0].Topic != target.Topic || len(q.Topics[0].Partitions) != 1 || q.Topics[0].Partitions[0].Partition != 0 || q.Topics[0].Partitions[0].FetchOffset != offset {
				t.Fatal("independent exact read-committed fetch")
			}
			rec := kafka.Record{Offset: offset, Key: kafka.NewBytes(bytes.Clone(storedKey)), Value: kafka.NewBytes(bytes.Clone(storedValue)), Headers: storedHeaders}
			return &fetchAPI.Response{Topics: []fetchAPI.ResponseTopic{{Topic: target.Topic, Partitions: []fetchAPI.ResponsePartition{{Partition: 0, HighWatermark: offset + 1, LastStableOffset: offset + 1, LogStartOffset: 0, RecordSet: protocol.RecordSet{Records: kafka.NewRecordReader(rec)}}}}}}, nil
		default:
			t.Fatal("observer attempted non-read protocol", msg)
			return nil, ErrUnknown
		}
	})
	// In this synthetic log, the independently known actual committed offset
	// is supplied to the observer, not guessed from the lost producer ACK.
	at := KafkaPublicationLocator{target.ClusterID, target.Topic, 0, offset}
	receipt, e := observer.Observe(t.Context(), at)
	if e != nil || fetches != 1 {
		t.Fatal("actual file-backed observation path", e, fetches)
	}
	observer.Close()
	store.Close()
	store, e = OpenStockActorObservationStoreV1(storePin)
	if e != nil {
		t.Fatal("actual observer durable reopen", e)
	}
	defer store.Close()
	observer, e = NewSecureStockActorPublicationObserverV1(target, original, scope, approval, prodPin, obsPin, obsCred, vkey, store)
	if e != nil {
		t.Fatal(e)
	}
	defer observer.Close()
	observer.s.client.Transport = syntheticActorBrokerRTV1(func(context.Context, net.Addr, kafka.Request) (kafka.Response, error) {
		t.Fatal("durable original unnecessarily fetched again")
		return nil, ErrUnknown
	})
	saved, e := observer.Observe(t.Context(), at)
	if e != nil || !bytes.Equal(saved.ReceiptOriginal, receipt.ReceiptOriginal) || !bytes.Equal(saved.ReadbackProofOriginal, receipt.ReadbackProofOriginal) || !bytes.Equal(saved.ReceiptSignature, receipt.ReceiptSignature) {
		t.Fatal("immutable receipt replay after file reopen", e)
	}
	// Separate current externally provisioned synthetic admission over exact
	// durable receipt evidence, then native importer lost-ACK and replay.
	a.Purpose = "RECEIPT"
	a.ClaimApprovalRef = a.ApprovalRef
	a.ApprovalRef = scope.ReceiptApprovalRef
	a.IssuedUnix = time.Now().UTC().Unix()
	a.ReceiptEvidenceSHA256 = ownerModeDigestV3(append(append([]byte(StockActorPublicationReceiptDomainV1), saved.ReceiptOriginal...), saved.ReceiptSignature...))
	a.ReadbackProofSHA256 = ownerModeDigestV3(saved.ReadbackProofOriginal)
	p := prep.pin
	p.Expected = a
	in.ApprovalOriginal = recoveryJSONV3(t, a)
	in.ApprovalSignature = protectSignV1(31, StockActorPublicationAdmissionDomainV1, in.ApprovalOriginal)
	prepared, e := PrepareStockActorReceiptImportV1(p, in, hpin, env, original, saved, time.Now().UTC().Unix())
	if e != nil {
		t.Fatal("independent current receipt admission", e)
	}
	cfg.Pin = p
	cfg.TLS = importTLS
	cfg.ServerSPKISHA256 = rnTestHash("dedicated receipt composition server")
	importer, e := NewStockActorNativeReceiptClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer importer.Close()
	nativeImports := 0
	var nativeAck StockActorPublicationAckV1
	importer.state.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		nativeImports++
		b, _ := io.ReadAll(req.Body)
		q, e := DecodeStockActorPublicationReceiptImportRequestV1(b)
		if e != nil || req.URL.Path != StockActorPublicationReceiptImportPathV1 || len(req.Header) != 1 || !bytes.Equal(q.Receipt.ReceiptOriginal, saved.ReceiptOriginal) || !bytes.Equal(q.Receipt.ReadbackProofOriginal, saved.ReadbackProofOriginal) {
			t.Fatal("independent fixed receipt import", e)
		}
		nativeAck = StockActorPublicationAckV1{1, "ACK_RECORDED", a.AttemptRef, a.ClaimApprovalRef, a.ApprovalRef, a.PreviousDispatch + 1, a.KeySHA256, scope.EventSHA256, a.ReceiptEvidenceSHA256, "100"}
		return nil, errors.New("synthetic native ACK lost")
	})}
	if v, e := importer.ImportReceipt(t.Context(), prepared); e == nil {
		t.Fatal("unknown native ACK promoted")
	} else if _, _, ok = v.Original(); ok {
		t.Fatal("opaque ACK without actual response")
	}
	if _, e = importer.ImportReceipt(t.Context(), prepared); e == nil || nativeImports != 1 {
		t.Fatal("native import auto retry")
	}
	importerReplay, e := NewStockActorNativeReceiptClientV1(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer importerReplay.Close()
	nativeAck.Status = "ACK_REPLAYED"
	importerReplay.state.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		nativeImports++
		var q StockActorPublicationReceiptImportRequestV1
		b, _ := io.ReadAll(req.Body)
		if json.Unmarshal(b, &q) != nil || !bytes.Equal(q.Receipt.ReceiptSignature, saved.ReceiptSignature) {
			t.Fatal("receipt replay altered")
		}
		return actorNativeResponseV1(recoveryJSONV3(t, nativeAck)), nil
	})}
	got, e := importerReplay.ImportReceipt(t.Context(), prepared)
	if e != nil {
		t.Fatal("actual synthetic original ACK recovery", e)
	}
	ack, _, ok := got.Original()
	if !ok || ack != nativeAck || nativeImports != 2 || produces != 1 || fetches != 1 || nativeClaims != 2 {
		t.Fatal("logical one attempt/observed immutable receipt/reconcile-only", ack, nativeImports, produces, fetches, nativeClaims)
	}
}
