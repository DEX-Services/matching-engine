#!/bin/sh
# Actual matcher Book and owned-authority client vs private native backend.
# Overlay only a disposable backend test; never edit its checkout or deploy.
set -eu
umask 077
engine=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
backend=$(CDPATH= cd -- "${1:-$engine/../Dex-Backend}" && pwd)
mode=${2:-run}
case "$mode" in run|--prepare) ;; *) exit 2 ;; esac
work=$(mktemp -d /tmp/bitdx-v2-owned-transport-probe-XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
(cd "$engine"; go test -race -c -o "$work/matcher-owned-probe" ./cmd/engine)
chmod 700 "$work/matcher-owned-probe"
python3 - "$backend/internal/api/futures_v2_standard_owned_transport_native_test.go" "$work" <<'PY'
import json, pathlib, sys
source, work = map(pathlib.Path, sys.argv[1:])
raw = source.read_text()

def replace(old,new):
 global raw
 if raw.count(old) != 1:
  raise SystemExit("Native owned fixture changed; refusing unverified overlay")
 raw=raw.replace(old,new,1)

replace('"encoding/hex"', '"encoding/hex"\n "encoding/pem"\n "os/exec"\n "sync/atomic"')
replace('server := func(wantURI string)', 'var ownedTLS nativeSettlementInteropTLS\n var withhold atomic.Bool\n server := func(wantURI string)')
replace('s := httptest.NewUnstartedServer(mx)', r'''if wantURI==uri { ownedTLS=f }
  s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if !withhold.Swap(false) { mx.ServeHTTP(w,r); return }
   lost:=httptest.NewRecorder()
   mx.ServeHTTP(lost,r)
   if lost.Code!=http.StatusOK { t.Error("fixture failed to durably accept before withholding its reply"); w.WriteHeader(lost.Code); return }
   w.WriteHeader(http.StatusServiceUnavailable)
  }))''')
start=raw.index('fresh := use(srv, client, maker, ')
end=raw.index('// The role-guarded proof route did not execute the fill.',start)
old=raw[start:end]
fixture_has_issuer="handoffCheckpoint" in raw
if not fixture_has_issuer and "BITDX_NATIVE_STANDARD_GATEWAY_HANDOFF" in raw:
 raise SystemExit("native issuer fixture lacks signed held-lane checkpoint")
raw=raw[:start]+r'''probe := func(server *httptest.Server, phase string, generation int, activeToken string, lost bool)*repo.StandardV2OwnedPreparation{
  t.Helper()
  bin:=os.Getenv("BITDX_NATIVE_OWNED_MATCHER_PROBE")
  st,err:=os.Lstat(bin)
  if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0700||
   !strings.HasPrefix(filepath.Base(filepath.Dir(bin)),"bitdx-v2-owned-transport-probe-")||
   filepath.Base(bin)!="matcher-owned-probe" { t.Fatal("invalid private temporary owned matcher probe") }
  fixture,err:=os.MkdirTemp("/tmp","bitdx-v2-wallet-interop-")
  if err!=nil{t.Fatal(err)}
  defer os.RemoveAll(fixture)
  put:=func(name string,b []byte){
   t.Helper()
   if err:=os.WriteFile(filepath.Join(fixture,name),b,0600);err!=nil{t.Fatal(err)}
  }
  put("marker",[]byte("BITDX_STANDARD_OWNED_TRANSPORT_INTEROP_V1\n"))
  put("wallet-ca.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:ownedTLS.caDER}))
  put("writer-cert.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:ownedTLS.writer.Certificate[0]}))
  put("writer-key.pem",pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:ownedTLS.writerPK}))
  entry:=func(r repo.StandardV2OwnedRequest)map[string]any{
   return map[string]any{"ApprovalID":r.ApprovalID,"ClientID":r.ClientID,"Ticket":tkt(r.ApprovalID),"Command":json.RawMessage(r.Payload)}
  }
  plan:=map[string]any{"origin":server.URL,"walletUri":nativeSettlementWalletURI,"writerUri":uri,
   "symbol":symbol,"writer":writer,"epoch":generation,"leaseToken":activeToken,"Release":release,
   "ReleaseEpoch":ep,"Checkpoint":"fixture-owned-checkpoint","Phase":phase,"ExpectLost":lost,"Maker":entry(maker),"Taker":entry(taker)}
  /* exact held-lane initial evidence */
  doc,err:=json.Marshal(plan)
  if err!=nil{t.Fatal(err)}
  put("owned-transport-probe.json",doc)
  child:=exec.CommandContext(ctx,bin,"-test.run","^TestStandardWalletOwnedTransportNativeProbe$","-test.v")
  child.Dir=fixture
  child.Env=[]string{"HOME="+fixture,"PATH="+os.Getenv("PATH"),"BITDX_V2_OWNED_TRANSPORT_INTEROP_DIR="+fixture}
  if lost { withhold.Store(true) }
  out,err:=child.CombinedOutput()
  if err!=nil||!strings.Contains(string(out),"--- PASS: TestStandardWalletOwnedTransportNativeProbe"){
   t.Fatalf("actual matcher owned authority probe failed (%s): %v\n%s",phase,err,out)
  }
  t.Logf("%s",out)
  if phase!="prepare"&&phase!="order"{return nil}
  b,err:=os.ReadFile(filepath.Join(fixture,"owned-preparation.json"))
  var proof repo.StandardV2OwnedPreparation
  if err!=nil||json.Unmarshal(b,&proof)!=nil||proof.EffectID==""||proof.EvidenceID==""||proof.Replayed{
   t.Fatal("missing canonical verified Book opening proof")
  }
  return &proof
 }
 phase:="prepare"
 if os.Getenv("BITDX_NATIVE_STANDARD_GATEWAY_HANDOFF")=="1" {phase="order"}
 p := probe(srv,phase,gen,token,phase!="order")
 retry:=use(srv,client,maker,tkt(maker.ApprovalID),gen,nil,200)
 makerDigest:=sha256.Sum256(maker.Payload)
 if retry.Receipt==nil || !retry.Receipt.Replayed || retry.Receipt.WriterEpoch!=gen || retry.Receipt.CommandDigest!=hex.EncodeToString(makerDigest[:]) {
  t.Fatal("matcher reserve lost confirmation was not an exact immutable native replay")
 }
 seal := func(in repo.StandardV2OwnedRequest, v int64) repo.StandardV2OwnedRequest {
  return repo.StandardV2OwnedRequest{Operation:"seal",Symbol:symbol,OrderID:in.OrderID,Account:in.Account,ClientID:in.ClientID,Version:v}
 }
 var preEffects,preOutbox int
 wantEffects:=0
 if phase=="order" {wantEffects=1}
 if e:=admin.QueryRow(ctx,"SELECT (SELECT count(*) FROM bitdx_v2_authority.ordinary_opening_fill_receipts_v1),(SELECT count(*) FROM bitdx_v2_authority.ordinary_opening_fill_outbox_v1)").Scan(&preEffects,&preOutbox);e!=nil||preEffects!=wantEffects||preOutbox!=wantEffects{
  t.Fatal("native proof and held order route did not match the exact canonical fill/outbox counts",e)
 }
 '''+raw[end:]
if fixture_has_issuer:
 replace('/* exact held-lane initial evidence */',r"""if phase=="order" {
   sha:=sha256.Sum256(handoffCheckpoint.Snapshot)
   plan["Initial"]=map[string]any{"Snapshot":handoffCheckpoint.Snapshot,"Manifest":handoffCheckpoint.Manifest,"Signature":handoffCheckpoint.Signature,
    "Pin":map[string]any{"ReleaseRef":release,"ReleaseEpoch":ep,"Sequence":1,"CheckpointRef":"fixture-owned-checkpoint",
     "ApprovalRef":"fixture-held-lane-independent-recovery","SnapshotSHA256":hex.EncodeToString(sha[:]),"Signer":handoffCheckpoint.SignerPubKey}}
  }""")
else:
 replace('/* exact held-lane initial evidence */','if phase=="order"{t.Fatal("issuer handoff fixture is missing")}')
replace('if got := use(srv, client, seal(taker, 2), "", gen, nil, 200); got.Outcome != "FILLED" {\n\t\tt.Fatal("taker seal not canonical")\n\t}', 'probe(srv,"seal",gen,token,false)')
replace('originalAuthority.Close()', 'originalAuthority.Close()\n probe(restarted,"replay",gen+1,nextToken,false)')
replacement=work/"owned-native-overlay.go"
replacement.write_text(raw)
(work/"overlay.json").write_text(json.dumps({"Replace":{str(source):str(replacement)}}))
PY
if [ "$mode" = --prepare ]; then
 trap - EXIT
 printf '%s\n' "$work"
 exit 0
fi

BITDX_NATIVE_OWNED_MATCHER_PROBE="$work/matcher-owned-probe"  BITDX_NATIVE_STANDARD_OWNED_HTTP=1 BITDX_CANONICAL_TREASURY_TEST_PORT="${BITDX_CANONICAL_TREASURY_TEST_PORT:-56587}"  GOFLAGS="-overlay=$work/overlay.json"  /bin/sh "$backend/internal/repo/testdata/run-standard-canonical-treasury-native.sh"
