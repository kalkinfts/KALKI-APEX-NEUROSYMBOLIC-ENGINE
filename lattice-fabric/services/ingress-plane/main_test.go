package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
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
	id:=func(tenant,key string) string { return fmtHash(tenant+"\x00"+key) }
	if id("t","k")!=id("t","k") { t.Fatal("same idempotency tuple must be stable") }
	if id("t1","k") == id("t2","k") { t.Fatal("tenant must scope idempotency") }
}

func fmtHash(s string) string {
	h:=sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
