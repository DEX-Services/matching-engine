#!/bin/sh
# Native, private matcher → signed read-only backend recovery interop.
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
(cd "$engine"; go test -race -c -o "$work/matcher-recovery-probe" ./cmd/engine)
chmod 700 "$work/matcher-recovery-probe"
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
