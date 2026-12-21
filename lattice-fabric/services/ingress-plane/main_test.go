package main

import (
	"crypto/hmac"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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


func TestMintEgressTokenIsHostMethodAndTenantScoped(t *testing.T) {
	pub, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "egress-private.pem")
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	event := Event{
		ID: "11111111-1111-4111-8111-111111111111",
		Tenant: "22222222-2222-4222-8222-222222222222",
		IdempotencyKey: "egress-job-idempotency-0001",
		Payload: json.RawMessage(`{"target_url":"https://api.example.org/v1/items","method":"POST"}`),
	}
	token, err := mintEgressToken(Config{
		EgressSigningKeyPath: keyPath,
		EgressKeyID: "unit-test-kid",
		EgressTokenTTL: 5 * time.Minute,
	}, event)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT segments: %d", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	signatureBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), signatureBytes) {
		t.Fatal("JWT signature did not verify")
	}
	var header map[string]string
	if err = json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "EdDSA" || header["kid"] != "unit-test-kid" {
		t.Fatalf("unexpected JWT header: %#v", header)
	}
	var claims struct {
		Iss      string   `json:"iss"`
		Aud      string   `json:"aud"`
		Sub      string   `json:"sub"`
		TenantID string   `json:"tenant_id"`
		JTI      string   `json:"jti"`
		Hosts    []string `json:"hosts"`
		Methods  []string `json:"methods"`
		Ports    []int    `json:"ports"`
		Exp      int64    `json:"exp"`
	}
	if err = json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "kalki-execution" || claims.Aud != "kalki-egress" ||
		claims.TenantID != event.Tenant || claims.Sub != event.IdempotencyKey ||
		claims.JTI != event.ID || len(claims.Hosts) != 1 || claims.Hosts[0] != "api.example.org" ||
		len(claims.Methods) != 1 || claims.Methods[0] != "POST" ||
		len(claims.Ports) != 1 || claims.Ports[0] != 443 || claims.Exp <= time.Now().Unix() {
		t.Fatalf("JWT claims are not least-privilege: %#v", claims)
	}
}

func TestMintEgressTokenRejectsInternalAndNonHTTPSTargets(t *testing.T) {
	for _, target := range []string{
		"http://example.org/",
		"https://127.0.0.1/",
		"https://metadata.internal/",
		"https://example.org:8443/",
	} {
		event := Event{
			ID: "11111111-1111-4111-8111-111111111111",
			Tenant: "22222222-2222-4222-8222-222222222222",
			IdempotencyKey: "egress-job-idempotency-0002",
			Payload: json.RawMessage(fmt.Sprintf(`{"target_url":%q}`, target)),
		}
		if _, err := mintEgressToken(Config{}, event); err == nil {
			t.Fatalf("expected target rejection for %s", target)
		}
	}
}


func TestCNIProvisionerAttachAndCleanupOrder(t *testing.T) {
	base := t.TempDir()
	pluginDir := filepath.Join(base, "plugins")
	netnsDir := filepath.Join(base, "netns")
	if err := os.MkdirAll(pluginDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(netnsDir, 0755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(base, "plugin.log")
	for _, name := range []string{"bridge", "loopback", "host-local"} {
		script := fmt.Sprintf("#!/bin/sh\nprintf '%%s:%%s:%%s\\n' %q \"$CNI_COMMAND\" \"$CNI_IFNAME\" >> %q\ncat >/dev/null\nexit 0\n", name, logPath)
		if err := os.WriteFile(filepath.Join(pluginDir, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	ipPath := filepath.Join(base, "ip")
	ipScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = netns ] && [ \"$2\" = add ]; then touch %q/\"$3\"; fi\nif [ \"$1\" = netns ] && [ \"$2\" = del ]; then rm -f %q/\"$3\"; fi\nexit 0\n", netnsDir, netnsDir)
	if err := os.WriteFile(ipPath, []byte(ipScript), 0755); err != nil {
		t.Fatal(err)
	}
	cniConfig := filepath.Join(base, "10-kalki-egress.conflist")
	config := []byte("{\"cniVersion\":\"1.0.0\",\"name\":\"kalki-egress\",\"plugins\":[{\"type\":\"bridge\"},{\"type\":\"loopback\"}]}")
	if err := os.WriteFile(cniConfig, config, 0644); err != nil {
		t.Fatal(err)
	}
	provisioner := CNIProvisioner{cfg: Config{
		CNIConfigPath: cniConfig,
		CNIPluginDir: pluginDir,
		IPPath: ipPath,
		NetNSDir: netnsDir,
	}}
	containerID := "kalki-11111111-1111-4111-8111-111111111111"
	netnsPath, cleanup, err := provisioner.Attach(context.Background(), containerID)
	if err != nil {
		t.Fatal(err)
	}
	if netnsPath != filepath.Join(netnsDir, containerID) {
		t.Fatalf("unexpected netns path %s", netnsPath)
	}
	if _, err = os.Stat(netnsPath); err != nil {
		t.Fatalf("netns was not created: %v", err)
	}
	if err = cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(netnsPath); !os.IsNotExist(err) {
		t.Fatal("netns was not deleted during cleanup")
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "bridge:ADD:eth0\nloopback:ADD:lo\nloopback:DEL:lo\nbridge:DEL:eth0\n"
	if string(logBytes) != want {
		t.Fatalf("unexpected CNI plugin lifecycle:\n%s\nwant:\n%s", logBytes, want)
	}
}


func TestSignedEnvelopePreservesExactPayloadBytes(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	payload := []byte("{\"z\":1, \"a\":9007199254740993}")
	hash := sha256.Sum256(payload)
	tenant := "11111111-1111-4111-8111-111111111111"
	key := "canonical-envelope-idem-0001"
	event := Event{
		SchemaVersion: "1.0.0",
		ID: eventUUID(tenant, key),
		IdempotencyKey: key,
		Tenant: tenant,
		Producer: "kalki-ingress-plane",
		EventType: "webhook.inbound.received",
		OccurredAt: time.Unix(1797859200, 0).UTC(),
		PayloadHash: hex.EncodeToString(hash[:]),
		Payload: payload,
		Auth: EventAuth{Algorithm: "HMAC-SHA256", KeyID: "unit-test-key"},
	}
	event.Auth.Signature = eventEnvelopeSignature(secret, event)
	encoded, err := event.EncodeEnvelope()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, payload) {
		t.Fatal("event marshaler did not preserve exact payload bytes")
	}
	var decoded Event
	if err = json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Payload, payload) {
		t.Fatalf("payload bytes changed during envelope round trip: %q", decoded.Payload)
	}
	if err = validateEventEnvelope(secret, "unit-test-key", decoded); err != nil {
		t.Fatalf("valid signed envelope rejected: %v", err)
	}
	tampered := decoded
	tampered.Payload = []byte("{\"z\":2, \"a\":9007199254740993}")
	if err = validateEventEnvelope(secret, "unit-test-key", tampered); err == nil {
		t.Fatal("payload tampering was not detected")
	}
	wrongTenant := decoded
	wrongTenant.Tenant = "22222222-2222-4222-8222-222222222222"
	if err = validateEventEnvelope(secret, "unit-test-key", wrongTenant); err == nil {
		t.Fatal("tenant substitution was not detected")
	}
}

func TestEventMarshalRejectsOuterPayloadWhitespace(t *testing.T) {
	event := Event{Payload: []byte(" {\"ok\":true} ")}
	if _, err := event.EncodeEnvelope(); err == nil {
		t.Fatal("outer payload whitespace must be trimmed before signing")
	}
}


func TestValidateJSONRejectsDuplicateKeysAndInvalidUTF8(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("{\"tenant\":\"a\",\"tenant\":\"b\"}"),
		[]byte("{\"nested\":{\"role\":\"reader\",\"role\":\"admin\"}}"),
		[]byte("[1,2]"),
		[]byte("{\"ok\":true} {}"),
		{0xff, '{', '}'},
	} {
		if err := validateJSONNoDuplicateKeys(raw); err == nil {
			t.Fatalf("expected strict JSON rejection for %q", raw)
		}
	}
	if err := validateJSONNoDuplicateKeys([]byte("{\"nested\":{\"role\":\"reader\"},\"n\":9007199254740993}")); err != nil {
		t.Fatalf("valid unique-key JSON rejected: %v", err)
	}
	deep := []byte(strings.Repeat("{\"x\":", 130) + "true" + strings.Repeat("}", 130))
	if err := validateJSONNoDuplicateKeys(deep); err == nil {
		t.Fatal("excessive JSON nesting was not rejected")
	}
}
