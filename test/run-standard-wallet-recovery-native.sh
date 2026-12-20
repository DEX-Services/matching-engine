#!/bin/sh
# Native private matcher → signed backend recovery and separately fenced test inbox.
# The backend overlay only extends its disposable native test with probes.
# Never reads deployment configuration or modifies the backend checkout.
set -eu
umask 077
engine=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
backend=$(CDPATH= cd -- "${1:-$engine/../Dex-Backend}" && pwd)
work=$(mktemp -d /tmp/bitdx-v2-recovery-probe-XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
(cd "$engine"; go test -race -c -o "$work/matcher-recovery-probe" ./cmd/engine
 go test -race -c -o "$work/wallet-publication-probe" ./internal/futuresv2wallet)
cp "$engine/test/fixtures/standard-wallet-publication-native.sql" "$work/publication.sql"
chmod 700 "$work/matcher-recovery-probe" "$work/wallet-publication-probe"
python3 - "$backend/internal/api/futures_v2_standard_recovery_native_test.go" "$work" <<'PY'
import json, pathlib, sys
source, work = map(pathlib.Path, sys.argv[1:])
raw = source.read_text()

def replace_once(old,new):
 global raw
 if raw.count(old) != 1:
  raise SystemExit("Native recovery fixture ABI changed; no unverified overlay applied")
 raw=raw.replace(old,new,1)

replace_once('"encoding/hex"', '"encoding/hex"\n "encoding/pem"\n "os/exec"')
replace_once('makeServer := func(uri string)', 'var matcherFixture nativeSettlementInteropTLS\n makeServer := func(uri string)')
old='fixture := newNativeSettlementInteropTLS(t, clientURI)'
replace_once(old,old+'\n if uri == clientURI { matcherFixture = fixture }')
needle='if phase == "reopen" {\n\t\tr := call'
probe=r'''matcherProbe := func(checkpoint string, reply repo.StandardV2RecoveryReply, orders int){
  t.Helper()
  bin:=os.Getenv("BITDX_NATIVE_RECOVERY_MATCHER_PROBE")
  st, err:=os.Lstat(bin)
  if err!=nil||!st.Mode().IsRegular()||st.Mode().Perm()!=0700||
   !strings.HasPrefix(filepath.Base(filepath.Dir(bin)),"bitdx-v2-recovery-probe-")||
   filepath.Base(bin)!="matcher-recovery-probe"{
   t.Fatal("not the private temporary matcher recovery probe")
  }
  fixtureDir,err:=os.MkdirTemp("/tmp","bitdx-v2-wallet-interop-")
  if err!=nil{t.Fatal(err)}
  defer os.RemoveAll(fixtureDir)
  put:=func(name string,raw []byte){
   t.Helper()
   if err:=os.WriteFile(filepath.Join(fixtureDir,name),raw,0600);err!=nil{t.Fatal(err)}
  }
  put("marker",[]byte("BITDX_STANDARD_RECOVERY_WALLET_INTEROP_V1\n"))
  put("wallet-ca.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:matcherFixture.caDER}))
  put("writer-cert.pem",pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:matcherFixture.writer.Certificate[0]}))
  put("writer-key.pem",pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:matcherFixture.writerPK}))
  sha:=sha256.Sum256(reply.Snapshot)
  cfg,err:=json.Marshal(map[string]any{
    "origin":srv.URL,"walletUri":nativeSettlementWalletURI,"writerUri":clientURI,"symbol":symbol,"writer":writer,
    "epoch":generation,"leaseToken":token,"ExpectedOrders":orders,
    "Pin":map[string]any{"ReleaseRef":release,"CheckpointRef":checkpoint,"ApprovalRef":"fixture-independent-cutover",
      "SnapshotSHA256":hex.EncodeToString(sha[:]),"ReleaseEpoch":epoch,"Sequence":reply.Sequence,"Signer":key.Public().(ed25519.PublicKey)},
  })
  if err!=nil{t.Fatal(err)}
  put("recovery-probe.json",cfg)
  child:=exec.CommandContext(ctx,bin,"-test.run","^TestStandardWalletRecoveryNativeProbe$","-test.v")
  child.Dir=fixtureDir
  child.Env=[]string{"HOME="+fixtureDir,"PATH="+os.Getenv("PATH"),"BITDX_V2_RECOVERY_INTEROP_DIR="+fixtureDir}
  raw,err:=child.CombinedOutput()
  if err!=nil||!strings.Contains(string(raw),"--- PASS: TestStandardWalletRecoveryNativeProbe"){
   t.Fatalf("actual matcher standard snapshot client failed: %v\n%s",err,raw)
  }
  t.Logf("actual matcher snapshot client: %s",raw)
  mirrorBin := filepath.Join(filepath.Dir(bin),"wallet-publication-probe")
  if f,x:=os.Lstat(mirrorBin);x!=nil||!f.Mode().IsRegular()||f.Mode().Perm()!=0700{t.Fatal("invalid publication probe")}
  if phase=="initial" {
   ddl,x:=os.ReadFile(filepath.Join(filepath.Dir(bin),"publication.sql"))
   if x!=nil{t.Fatal(x)}
   if _,x=admin.Exec(ctx,string(ddl));x!=nil{t.Fatalf("fixture-only publication schema failed: %v",x)}
  }
  // Only the native fixture owner provisions a separate short-lived publisher
  // grant. Its owner, seed and generation are unrelated to the matcher lease.
  const pubOwner, approval = "isolated-outbox-workload","fixture-verified-publisher"
  base := func(gen,seq int64,pin string)(map[string]any,string){
   tok:=sha256.Sum256([]byte("fixture-publisher-only:"+root+":"+strconv.FormatInt(gen,10)))
   credential:=hex.EncodeToString(tok[:])
   return map[string]any{
    "Stream":map[string]any{"Symbol":symbol,"ReleaseRef":release,"ReleaseEpoch":epoch},
    "Publisher":pubOwner,"ApprovalID":approval,"Generation":gen,"Sequence":seq,"SnapshotSHA256":pin,
    "ExpiresAt":time.Now().Add(4*time.Minute).UTC(),"Credential":credential,
   },credential
  }
  nextGen:=int64(25)
  old:=map[string]any{}
  if phase=="reopen" {
   nextGen++
   var priorPin string
   if x:=admin.QueryRow(ctx,"SELECT snapshot_sha FROM matcher_pub_fixture.grant_head WHERE symbol=$1 AND generation=25",symbol).Scan(&priorPin);x!=nil{t.Fatal(x)}
   old,_=base(25,3,priorPin)
  }
  pin:=hex.EncodeToString(sha[:])
  grant, secret:=base(nextGen,reply.Sequence,pin)
  secretSum:=sha256.Sum256([]byte(secret))
  _,err=admin.Exec(ctx,`INSERT INTO matcher_pub_fixture.grant_head(symbol,release_ref,release_epoch,publisher,approval_id,generation,sequence,snapshot_sha,token_sha,expires_at)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp()+interval '4 minutes')
    ON CONFLICT (symbol) DO UPDATE SET generation=EXCLUDED.generation,sequence=EXCLUDED.sequence,
    snapshot_sha=EXCLUDED.snapshot_sha,token_sha=EXCLUDED.token_sha,expires_at=EXCLUDED.expires_at`,
   symbol,release,epoch,pubOwner,approval,nextGen,reply.Sequence,pin,hex.EncodeToString(secretSum[:]))
  if err!=nil{t.Fatal(err)}
  input,err:=json.Marshal(map[string]any{"SocketDir":root,"Port":o.ConnConfig.Port,"Phase":phase,"Grant":grant,"Old":old})
  if err!=nil{t.Fatal(err)}
  put("publication-probe.json",input)
  deliver:=exec.CommandContext(ctx,mirrorBin,"-test.run","^TestStandardWalletPublicationNativeProbe$","-test.v")
  deliver.Dir=fixtureDir
  deliver.Env=child.Env
  out,err:=deliver.CombinedOutput()
  if phase=="initial"{
   fault,ok:=err.(*exec.ExitError)
   if !ok || fault.ExitCode()!=77 || !strings.Contains(string(out),"relay exits before ACK"){
    t.Fatalf("native receiver did not commit before intentional relay stop: %v\n%s",err,out)
   }
   var durable,cursor int
   if e:=admin.QueryRow(ctx,"SELECT (SELECT count(*) FROM matcher_pub_fixture.receiver_inbox),(SELECT count(*) FROM matcher_pub_fixture.cursor)").Scan(&durable,&cursor);e!=nil||durable!=1||cursor!=0{
    t.Fatal("ambiguous relay process advanced cursor or lost durable logical delivery",e)
   }
   t.Logf("%s",out)
  }else if err!=nil||!strings.Contains(string(out),"--- PASS: TestStandardWalletPublicationNativeProbe"){
   t.Fatalf("native exact outbox cold reconciliation failed: %v\n%s",err,out)
  }else{
   t.Logf("%s",out)
  }
 }
 '''
replace_once(needle,probe+needle)
old='r := call(srv, httpClient, symbol, "checkpoint-4", 4, generation, token, 200)'
replace_once(old,old+'\n matcherProbe("checkpoint-4",r,0)')
old='filled := call(srv, httpClient, symbol, "checkpoint-3", 3, generation, token, 200)'
replace_once(old,old+'\n matcherProbe("checkpoint-3",filled,1)')
replacement=work/"recovery-native-overlay.go"
replacement.write_text(raw)
(work/"overlay.json").write_text(json.dumps({"Replace":{str(source):str(replacement)}}))
PY
BITDX_NATIVE_RECOVERY_MATCHER_PROBE="$work/matcher-recovery-probe" \
 BITDX_NATIVE_STANDARD_RECOVERY=1 BITDX_CANONICAL_TREASURY_TEST_PORT="${BITDX_CANONICAL_TREASURY_TEST_PORT:-56575}" \
 GOFLAGS="-overlay=$work/overlay.json" \
 /bin/sh "$backend/internal/repo/testdata/run-standard-canonical-treasury-native.sh"
