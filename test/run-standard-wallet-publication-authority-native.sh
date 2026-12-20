#!/bin/sh
# Disposable private standard publication journal against pinned backend.
# Tests attestation acknowledgement; never imports a live delivery or contacts a broker.
set -eu
umask 077
engine=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
backend=$(CDPATH= cd -- "${1:-$engine/../Dex-Backend}" && pwd)
mode=${2:-run}
case "$mode" in run|--prepare) ;; *) exit 2 ;; esac
work=$(mktemp -d /tmp/bitdx-v2-publication-authority-XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
(cd "$engine"; go test -race -c -o "$work/publication-journal-probe" ./internal/futuresv2wallet)
chmod 700 "$work/publication-journal-probe"
python3 - "$backend/internal/api/futures_v2_standard_publication_transport_native_test.go" "$work" <<'PY'
import json,pathlib,sys
source,work=map(pathlib.Path,sys.argv[1:])
raw=source.read_text()
def sub(a,b):
 global raw
 if raw.count(a)!=1:
  raise SystemExit("native backend publication fixture changed; no unverified overlay applied: "+a[:90])
 raw=raw.replace(a,b,1)
sub('"crypto/sha256"','"crypto/sha256"\n "crypto/ed25519"')
sub('"encoding/hex"','"encoding/hex"\n "encoding/pem"\n "os/exec"\n "sync/atomic"')
sub('server := func(a', 'var publisherTLS nativeSettlementInteropTLS\n var withhold atomic.Bool\n server := func(a')
sub('s := httptest.NewUnstartedServer(mx)', r'''if peer==uri && expectedDest==dest {publisherTLS=cred}
  s:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if !withhold.Swap(false) {mx.ServeHTTP(w,r);return}
   lost:=httptest.NewRecorder()
   mx.ServeHTTP(lost,r)
   if lost.Code!=http.StatusOK{t.Error("fixture failed to approve the exact ACK before withholding its reply");w.WriteHeader(lost.Code);return}
   w.WriteHeader(http.StatusServiceUnavailable)
  }))''')
sub('request(s, ack, 2, token, nil, 409)',r'''request(s, ack, 2, token, nil, 409)
  fixture, err:=os.MkdirTemp("/tmp","bitdx-v2-wallet-interop-")
  if err!=nil{t.Fatal(err)}
  defer os.RemoveAll(fixture)
  bin:=os.Getenv("BITDX_NATIVE_PUBLICATION_MATCHER_PROBE")
  binInfo,err:=os.Lstat(bin)
  if err!=nil||!binInfo.Mode().IsRegular()||binInfo.Mode().Perm()!=0700||
    !strings.HasPrefix(filepath.Base(filepath.Dir(bin)),"bitdx-v2-publication-authority-")||filepath.Base(bin)!="publication-journal-probe"{
   t.Fatal("not the ephemeral local publication journal matcher")
  }
  put:=func(name string,p []byte){
   t.Helper()
   if err:=os.WriteFile(filepath.Join(fixture,name),p,0600);err!=nil{t.Fatal(err)}
  }
  put("marker",[]byte("BITDX_STANDARD_PUBLICATION_AUTHORITY_INTEROP_V1\n"))
  kafkaDir:=os.Getenv("BITDX_KAFKA_COMBINED_FIXTURE")
  if kafkaDir!=""{
   owned,x:=os.Lstat(kafkaDir)
   if x!=nil||!owned.IsDir()||owned.Mode().Perm()!=0700||
     !strings.HasPrefix(filepath.Base(kafkaDir),"bitdx-kafka-publication-native-"){t.Fatal("not the owned actual Kafka/PG fixture")}
   marker,x:=os.ReadFile(filepath.Join(kafkaDir,"marker"))
   if x!=nil||string(marker)!="BITDX_KAFKA_PUBLICATION_NATIVE_V1\n"{t.Fatal("wrong actual Kafka fixture marker")}
   kp,x:=os.ReadFile(filepath.Join(kafkaDir,"canonical-plan.json"))
   if x!=nil{t.Fatal(x)}
   put("native-kafka-plan.json",kp)
  }
  // A separately signed, temporary pin over the exact canonical snapshot
  // built by the wallet database. No issuer or production trust is installed.
  const checkpoint, approval = "publication-native-wallet-checkpoint","synthetic-separate-wallet-approval"
  walletToken:=os.Getenv("BITDX_NATIVE_COMBINED_WALLET_TOKEN")
  if walletToken==""{walletToken="fixture-current-owned-writer-token"}
  var source struct{TradeID string `json:"tradeId"`}
  if err:=json.Unmarshal(event,&source);err!=nil||source.TradeID==""{t.Fatal("canonical journal did not identify an actual wallet trade")}
  key,private,err:=ed25519.GenerateKey(nil)
  if err!=nil{t.Fatal(err)}
  probe:=func(s *httptest.Server,phase string,current int,activeToken,prior string){
   t.Helper()
   put("wallet-ca.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:publisherTLS.caDER}))
   put("publisher-cert.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:publisherTLS.writer.Certificate[0]}))
   put("publisher-key.pem",pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:publisherTLS.writerPK}))
   var snapshot string
   var dbNow time.Time
   var walletWriter string
   var walletGeneration int64
   var residue []byte
   if x:=admin.QueryRow(ctx,
     `SELECT writer_id,generation,token_digest FROM bitdx_v2_authority.ordinary_hold_leases_v1
       WHERE release_ref=$1 AND release_epoch=$2 AND symbol=$3 AND active AND lease_expires_at>clock_timestamp() AND approved_until>clock_timestamp()`,
       release,epoch,symbol).Scan(&walletWriter,&walletGeneration,&residue);x!=nil{t.Fatal("canonical native recovery writer not independently leased",x)}
   tokenSHA:=sha256.Sum256([]byte(walletToken))
   if !bytes.Equal(residue,tokenSHA[:]){t.Fatal("wrong fixture wallet recovery lease commitment")}
   if x:=admin.QueryRow(ctx,`SELECT bitdx_v2_authority.build_ordinary_recovery_snapshot_v1($1,$2,$3),clock_timestamp()`,release,epoch,symbol).Scan(&snapshot,&dbNow);x!=nil{t.Fatal(x)}
   sha:=sha256.Sum256([]byte(snapshot))
   pin:=hex.EncodeToString(sha[:])
   m:=repo.RecoveryManifest{Version:1,Symbol:symbol,ReleaseRef:release,ReleaseEpoch:epoch,Writer:walletWriter,Generation:walletGeneration,
    CheckpointRef:checkpoint,Sequence:21,ApprovalRef:approval,Product:"LIMIT_GTC",Currency:"BI2XUSD",V1Drained:true,
    SnapshotSHA256:pin,IssuedAt:dbNow.Add(-time.Second).UTC(),ExpiresAt:dbNow.Add(5*time.Minute).UTC()}
   msg,x:=json.Marshal(m)
   if x!=nil{t.Fatal(x)}
   signed,x:=json.Marshal(map[string]any{"sequence":21,"snapshot":[]byte(snapshot),"manifest":msg,"signature":ed25519.Sign(private,msg)})
   if x!=nil{t.Fatal(x)}
   put("wallet-recovery-signed.json",signed)
   plan,x:=json.Marshal(map[string]any{"Origin":s.URL,"AuthorityURI":nativeSettlementWalletURI,"PublisherURI":uri,
    "WalletWriter":walletWriter,"WalletToken":walletToken,"WalletGeneration":walletGeneration,"ExpectedTrade":source.TradeID,"PublisherGeneration":current,"Token":activeToken,"OldToken":prior,
    "Destination":dest,"Phase":phase,"Stream":map[string]any{"Symbol":symbol,"ReleaseRef":release,"ReleaseEpoch":epoch},
    "Pin":map[string]any{"ReleaseRef":release,"CheckpointRef":checkpoint,"ApprovalRef":approval,"SnapshotSHA256":pin,
     "ReleaseEpoch":epoch,"Sequence":21,"Signer":key},
    "Attestation":map[string]any{"DestinationReceiptRef":ack.DestinationReceiptRef,"AttestationDigest":ack.AttestationDigest}})
   if x!=nil{t.Fatal(x)}
   put("publication-authority-probe.json",plan)
   cmd:=exec.CommandContext(ctx,bin,"-test.run","^TestPublicationJournalNativeProbe$","-test.v")
   cmd.Dir=fixture
   cmd.Env=[]string{"HOME="+fixture,"PATH="+os.Getenv("PATH"),"BITDX_V2_PUBLICATION_AUTHORITY_INTEROP_DIR="+fixture}
   if phase=="withhold-committed-ack" {withhold.Store(true)}
   if phase=="observe-real-kafka"{
    secret,x:=os.ReadFile(filepath.Join(kafkaDir,"independent-verifier-private.json"))
    if x!=nil{t.Fatal(x)}
    put("native-kafka-verifier-private.json",secret)
   }
   if phase=="verify-real-kafka-receipt"{
    public,x:=os.ReadFile(filepath.Join(kafkaDir,"independent-verifier-public.json"))
    if x!=nil{t.Fatal(x)}
    put("native-kafka-verifier-public.json",public)
   }
   out,x:=cmd.CombinedOutput()
   if x!=nil||!strings.Contains(string(out),"--- PASS: TestPublicationJournalNativeProbe"){
    t.Fatalf("native publication matcher phase %s failed: %v\n%s",phase,x,out)
   }
   t.Logf("%s",out)
  }
  probe(s,"before-attestation",2,token,"")
  if kafkaDir!="" {
   probe(s,"observe-real-kafka",2,token,"")
   if x:=os.Remove(filepath.Join(fixture,"native-kafka-verifier-private.json"));x!=nil{t.Fatal(x)}
   probe(s,"verify-real-kafka-receipt",2,token,"")
   b,x:=os.ReadFile(filepath.Join(fixture,"native-kafka-import-evidence.json"))
   var imported struct {DestinationReceiptRef,AttestationDigest string}
   if x!=nil||json.Unmarshal(b,&imported)!=nil || !strings.HasPrefix(imported.DestinationReceiptRef,"kafka-receipt-") {
    t.Fatal("no independent real Kafka receipt available for disposable canonical wallet import")
   }
   decoded,x:=hex.DecodeString(imported.AttestationDigest)
   if x!=nil||len(decoded)!=32 {t.Fatal("malformed verified Kafka attestation")}
   ack.DestinationReceiptRef,ack.AttestationDigest=imported.DestinationReceiptRef,imported.AttestationDigest
   copy(att[:],decoded)
  }'''.replace(chr(92)+'x60',chr(96)))
sub('fresh := request(s, ack, 4, nextToken, nil, 200)',r'''probe(s,"withhold-committed-ack",4,nextToken,"")
  var committed,advanced int
  if x:=admin.QueryRow(ctx,"SELECT (SELECT count(*) FROM bitdx_v2_authority.ordinary_publication_acks_v1),(SELECT acknowledged FROM bitdx_v2_authority.ordinary_publication_cursor_v1)").Scan(&committed,&advanced);x!=nil||committed!=1||advanced!=1{
   t.Fatal("expected a durable native acknowledgement and cursor before lost response",x)
  }
  fresh := request(s, ack, 4, nextToken, nil, 200)''')
sub('fresh.Replayed == nil || *fresh.Replayed', 'fresh.Replayed == nil || !*fresh.Replayed')
sub('reopened := newAuthority()',r'''admin.Close()
  pg:=os.Getenv("BITDX_LAB_PG_BIN")
  if pg==""{pg="/Library/PostgreSQL/18/bin"}
  restart:=exec.CommandContext(ctx,filepath.Join(pg,"pg_ctl"),"-D",real,"-m","fast","-l",filepath.Join(root,"postgres.log"),"-w","restart")
  restart.Dir=root
  if out,x:=restart.CombinedOutput();x!=nil{t.Fatalf("owned PostgreSQL restart failed: %v\n%s",x,out)}
  admin,e=pgxpool.NewWithConfig(ctx,o)
  if e!=nil{t.Fatal(e)}
  defer admin.Close()
  reopened := newAuthority()''')
sub('rotate(5, restartToken, "5 minutes")','rotate(5, restartToken, "5 minutes")\n probe(s,"successor",5,restartToken,nextToken)')
sub('request(s, read, 5, restartToken, nil, 503)','probe(s,"withdrawn",5,restartToken,nextToken)\n request(s, read, 5, restartToken, nil, 503)')
replace=work/"publication-authority-native-overlay.go"
replace.write_text(raw)
(work/"overlay.json").write_text(json.dumps({"Replace":{str(source):str(replace)}}))
PY
if [ "$mode" = --prepare ]; then
 trap - EXIT
 printf '%s\n' "$work"
 exit 0
fi

BITDX_NATIVE_PUBLICATION_MATCHER_PROBE="$work/publication-journal-probe" \
 BITDX_NATIVE_STANDARD_PUBLICATION_HTTP=1 BITDX_CANONICAL_TREASURY_TEST_PORT="${BITDX_CANONICAL_TREASURY_TEST_PORT:-56588}" \
 GOFLAGS="-overlay=$work/overlay.json" \
 /bin/sh "$backend/internal/repo/testdata/run-standard-canonical-treasury-native.sh"
