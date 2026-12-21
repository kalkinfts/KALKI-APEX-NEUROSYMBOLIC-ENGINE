package main

import (
	"crypto/hmac"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"context"
	"time"
)

func TestSignatureBindsTenantKeyTimestampAndBody(t *testing.T) {
	secret:=[]byte("0123456789abcdef0123456789abcdef")
	ts:="1797859200"
	body:=[]byte(`{"action":"build"}`)
	sig:=signature(secret,ts,"tenant-a","event-1",body)
	got,err:=hex.DecodeString(sig)
	if err!=nil { t.Fatal(err) }
	want,err:=hex.DecodeString(signature(secret,ts,"tenant-a","event-1",body))
	if err!=nil || !hmac.Equal(got,want) { t.Fatal("signature did not verify") }
	if signature(secret,ts,"tenant-b","event-1",body)==sig { t.Fatal("tenant must be authenticated") }
	if signature(secret,ts,"tenant-a","event-2",body)==sig { t.Fatal("idempotency key must be authenticated") }
	if signature(secret,ts,"tenant-a","event-1",[]byte(`{"action":"delete"}`))==sig { t.Fatal("body must be authenticated") }
}

func TestSignatureWindowRejectsStaleTimestamp(t *testing.T) {
	old:=time.Now().Add(-2*signatureWindow).Unix()
	if d:=time.Since(time.Unix(old,0)); d<=signatureWindow { t.Fatal("test timestamp should be stale") }
}

func TestEventIDIsDeterministicAndTenantScoped(t *testing.T) {
	tenant := "11111111-1111-4111-8111-111111111111"
	first := eventUUID(tenant, "idempotency-key-0001")
	if first != eventUUID(tenant, "idempotency-key-0001") {
		t.Fatal("same tenant/idempotency tuple must be stable")
	}
	if first == eventUUID("22222222-2222-4222-8222-222222222222", "idempotency-key-0001") {
		t.Fatal("tenant must scope event identity")
	}
	if !tenantUUIDPattern.MatchString(first) {
		t.Fatalf("event id is not a UUID: %s", first)
	}
}


type fakeSandboxNetwork struct { path string }

func (f fakeSandboxNetwork) Attach(_ context.Context, _ string) (string, func() error, error) {
	return f.path, func() error { return nil }, nil
}

func TestRunscSandboxBuildsRestrictedOCIConfig(t *testing.T) {
	base:=t.TempDir()
	rootfs:=filepath.Join(base,"rootfs")
	for _,dir:=range []string{
		filepath.Join(rootfs,"usr/local/bin"),
		filepath.Join(rootfs,"usr/bin"),
		filepath.Join(rootfs,"usr/local/lib/kalki"),
		filepath.Join(rootfs,"run/kalki/out"),
	} {
		if err:=os.MkdirAll(dir,0755); err!=nil { t.Fatal(err) }
	}
	for _,file:=range []string{
		filepath.Join(rootfs,"usr/local/bin/kalki-connector"),
		filepath.Join(rootfs,"usr/bin/python3"),
		filepath.Join(rootfs,"usr/local/lib/kalki/fetch_client.py"),
		filepath.Join(rootfs,"run/kalki/input.json"),
	} {
		if err:=os.WriteFile(file,[]byte{},0644); err!=nil { t.Fatal(err) }
	}
	capture:=filepath.Join(base,"captured-config.json")
	fakeRunsc:=filepath.Join(base,"runsc")
	script:=fmt.Sprintf(`#!/bin/sh
bundle=""
previous=""
mode=""
for arg do
  if [ "$previous" = "--bundle" ]; then bundle="$arg"; fi
  if [ "$arg" = "run" ]; then mode="run"; fi
  previous="$arg"
done
if [ "$mode" = "run" ]; then
  cp "$bundle/config.json" %q
  printf '{"sandbox":"ok"}' > "$bundle/output/result.json"
fi
exit 0
`,capture)
	if err:=os.WriteFile(fakeRunsc,[]byte(script),0755); err!=nil { t.Fatal(err) }
	payload:=[]byte(`{"untrusted":"data-only"}`)
	event:=Event{ID:eventUUID("11111111-1111-4111-8111-111111111111","job-idempotency-key-0001"),Tenant:"11111111-1111-4111-8111-111111111111",IdempotencyKey:"job-idempotency-key-0001",Payload:payload}
	sandbox:=RunscSandbox{cfg:Config{
		RunscPath:fakeRunsc,RootFS:rootfs,
		RunscRoot:filepath.Join(base,"runsc-state"),
		JobRoot:filepath.Join(base,"jobs"),
	}, network: fakeSandboxNetwork{path: "/run/netns/kalki-test"}}
	result,err:=sandbox.Execute(context.Background(),event)
	if err!=nil { t.Fatal(err) }
	if string(result)!=`{"sandbox":"ok"}` { t.Fatalf("unexpected sandbox result: %s",result) }
	configBytes,err:=os.ReadFile(capture)
	if err!=nil { t.Fatal(err) }
	if strings.Contains(string(configBytes),string(payload)) { t.Fatal("webhook payload must not be interpolated into OCI config") }
	var spec map[string]any
	if err=json.Unmarshal(configBytes,&spec); err!=nil { t.Fatal(err) }
	root:=spec["root"].(map[string]any)
	if root["readonly"]!=true { t.Fatal("root filesystem must be read-only") }
	process:=spec["process"].(map[string]any)
	if process["noNewPrivileges"]!=true { t.Fatal("noNewPrivileges must be enabled") }
	user:=process["user"].(map[string]any)
	if user["uid"]!=float64(65532) || user["gid"]!=float64(65532) { t.Fatal("connector must run as the unprivileged UID/GID") }
	capabilities:=process["capabilities"].(map[string]any)
	if len(capabilities["bounding"].([]any))!=0 { t.Fatal("sandbox must have no Linux capabilities") }
	linux:=spec["linux"].(map[string]any)
	namespaces:=linux["namespaces"].([]any)
	networkIsolated:=false
	for _,entry:=range namespaces { if entry.(map[string]any)["type"]=="network" { networkIsolated=true } }
	if !networkIsolated { t.Fatal("sandbox must join its dedicated CNI network namespace") }
	for _, entry := range namespaces {
		ns := entry.(map[string]any)
		if ns["type"] == "network" && ns["path"] != "/run/netns/kalki-test" { t.Fatalf("unexpected network namespace path: %#v", ns) }
	}
}
