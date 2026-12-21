package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

type idempotentSandbox struct {
	attempts atomic.Int32
	effects  atomic.Int32
	seen     sync.Map
}

func (s *idempotentSandbox) Execute(_ context.Context, e Event) ([]byte, error) {
	if !json.Valid(e.Payload) {
		return nil, fmt.Errorf("sandbox received invalid JSON")
	}
	s.attempts.Add(1)
	if _, loaded := s.seen.LoadOrStore(e.IdempotencyKey, struct{}{}); !loaded {
		s.effects.Add(1)
	}
	return []byte(`{"accepted":true}`), nil
}

func TestWebhookOutboxJetStreamAndWeightedSettlement(t *testing.T) {
	dbURL, natsURL := os.Getenv("DATABASE_URL"), os.Getenv("NATS_URL")
	if dbURL == "" || natsURL == "" {
		t.Skip("integration test requires PostgreSQL and NATS JetStream")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	secret := []byte("integration-test-secret-0123456789abcdef")
	tenantSeed := "11111111-1111-4111-8111-111111111111"
	runNonce := fmt.Sprintf("integration-%d", time.Now().UnixNano())
	tenant := eventUUID(tenantSeed, runNonce)
	key := fmt.Sprintf("integration-idempotency-%d", time.Now().UnixNano())
	shard := shardForKey(secret, tenant, key)
	cfg := Config{
		DatabaseURL: dbURL, NATSURL: natsURL, Secret: secret, WebhookKeyID: "integration-test-key",
		HTTPAddr: "127.0.0.1:0", RunscPath: "/usr/bin/runsc",
		RootFS: "/", RunscRoot: t.TempDir(), JobRoot: t.TempDir(),
	}
	p, err := NewPlane(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	for _, table := range []string{
		"webhook_outbox", "settlement_results", "capacity_reservations",
		"webhook_settlement", "tenant_capacity_shards",
	} {
		if _, err = p.db.Exec(ctx, "DELETE FROM "+table+" WHERE tenant_id=$1::uuid", tenant); err != nil {
			t.Fatalf("clean tenant rows from %s: %v", table, err)
		}
	}
	for i := int16(0); i < 64; i++ {
		capacity := int64(0)
		if i == shard {
			capacity = 2
		}
		if _, err = p.db.Exec(ctx, `
			INSERT INTO tenant_capacity_shards(tenant_id, shard_no, capacity_units)
			VALUES($1::uuid, $2, $3)
		`, tenant, i, capacity); err != nil {
			t.Fatal(err)
		}
	}

	body := []byte(`{"kind":"integration","value":7,"resource_units":1}`)
	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	sig := signature(secret, timestamp, tenant, key, body)
	send := func(idemKey, ts string, raw []byte, signatureValue string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/events", bytes.NewReader(raw))
		req.Header.Set("X-Kalki-Tenant", tenant)
		req.Header.Set("Idempotency-Key", idemKey)
		req.Header.Set("X-Kalki-Timestamp", ts)
		req.Header.Set("X-Kalki-Signature", signatureValue)
		rec := httptest.NewRecorder()
		p.webhook(rec, req)
		return rec
	}

	first := send(key, timestamp, body, sig)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first admission status=%d body=%s", first.Code, first.Body.String())
	}
	var accepted map[string]string
	if err = json.Unmarshal(first.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	eventID := accepted["event_id"]
	if !tenantUUIDPattern.MatchString(eventID) {
		t.Fatalf("unexpected event UUID %q", eventID)
	}

	duplicate := send(key, timestamp, body, sig)
	if duplicate.Code != http.StatusAccepted {
		t.Fatalf("duplicate admission status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
	var duplicateBody map[string]string
	if err = json.Unmarshal(duplicate.Body.Bytes(), &duplicateBody); err != nil {
		t.Fatal(err)
	}
	if duplicateBody["event_id"] != eventID || duplicateBody["status"] != "already_accepted" {
		t.Fatalf("duplicate did not converge: %#v", duplicateBody)
	}

	var reserved int64
	if err = p.db.QueryRow(ctx, `
		SELECT reserved_units FROM tenant_capacity_shards
		WHERE tenant_id=$1::uuid AND shard_no=$2
	`, tenant, shard).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	if reserved != 2 {
		t.Fatalf("expected exact 1.2x reservation rounded up to 2, got %d", reserved)
	}

	var outboxCount int
	if err = p.db.QueryRow(ctx, `
		SELECT count(*) FROM webhook_outbox
		WHERE tenant_id=$1::uuid AND event_id=$2::uuid
	`, tenant, eventID).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if outboxCount != 1 {
		t.Fatalf("expected exactly one outbox row, got %d", outboxCount)
	}
	var envelopeBytes []byte
	if err = p.db.QueryRow(ctx, `
		SELECT envelope FROM webhook_outbox
		WHERE tenant_id=$1::uuid AND event_id=$2::uuid
	`, tenant, eventID).Scan(&envelopeBytes); err != nil {
		t.Fatal(err)
	}
	var canonicalEvent Event
	if err = json.Unmarshal(envelopeBytes, &canonicalEvent); err != nil {
		t.Fatal(err)
	}
	if canonicalEvent.SchemaVersion != "1.0.0" ||
		canonicalEvent.EventType != "webhook.inbound.received" ||
		canonicalEvent.Producer != "kalki-ingress-plane" ||
		canonicalEvent.ID != eventID {
		t.Fatalf("outbox did not persist canonical event envelope: %#v", canonicalEvent)
	}
	if err = validateEventEnvelope(secret, cfg.WebhookKeyID, canonicalEvent); err != nil {
		t.Fatalf("canonical outbox envelope did not verify: %v", err)
	}
	if err = p.publishOutbox(ctx); err != nil {
		t.Fatalf("publish transactional outbox: %v", err)
	}
	var state string
	if err = p.db.QueryRow(ctx, `
		SELECT status FROM webhook_settlement
		WHERE tenant_id=$1::uuid AND idempotency_key=$2
	`, tenant, key).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "PUBLISHED" {
		t.Fatalf("expected PUBLISHED state, got %s", state)
	}

	durable := fmt.Sprintf("integration-%d", time.Now().UnixNano())
	sub, err := p.js.PullSubscribe(subjectPrefix+tenant, durable,
		nats.BindStream(streamName), nats.ManualAck(),
		nats.AckWait(10*time.Second), nats.MaxDeliver(3), nats.MaxAckPending(2))
	if err != nil {
		t.Fatal(err)
	}
	defer p.js.DeleteConsumer(streamName, durable)

	sandbox := &idempotentSandbox{}
	var failAfterEffect atomic.Bool
	failAfterEffect.Store(true)
	p.afterSandboxFn = func(_ Event, _ []byte) error {
		if failAfterEffect.CompareAndSwap(true, false) {
			return errors.New("injected worker crash after idempotent side effect, before result commit")
		}
		return nil
	}
	var failAck atomic.Bool
	failAck.Store(true)
	p.ackFn = func(message *nats.Msg) error {
		if failAck.CompareAndSwap(true, false) {
			return errors.New("injected worker crash after durable settlement, before broker ACK")
		}
		return message.Ack()
	}

	messages, err := sub.Fetch(1, nats.MaxWait(3*time.Second))
	if err != nil || len(messages) != 1 {
		t.Fatalf("fetch initial JetStream event: count=%d err=%v", len(messages), err)
	}
	if err = p.processEvent(ctx, sandbox, messages[0]); err == nil {
		t.Fatal("expected injected crash after external side effect")
	}
	if err = messages[0].NakWithDelay(10 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err = p.db.Exec(ctx, "UPDATE webhook_settlement SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE tenant_id=$1::uuid AND idempotency_key=$2", tenant, key); err != nil {
		t.Fatal(err)
	}

	retryOne, err := sub.Fetch(1, nats.MaxWait(3*time.Second))
	if err != nil || len(retryOne) != 1 {
		t.Fatalf("fetch first redelivery: count=%d err=%v", len(retryOne), err)
	}
	if err = p.processEvent(ctx, sandbox, retryOne[0]); err == nil {
		t.Fatal("expected injected ACK failure after durable settlement")
	}
	if err = retryOne[0].NakWithDelay(10 * time.Millisecond); err != nil {
		t.Fatal(err)
	}

	retryTwo, err := sub.Fetch(1, nats.MaxWait(3*time.Second))
	if err != nil || len(retryTwo) != 1 {
		t.Fatalf("fetch second redelivery: count=%d err=%v", len(retryTwo), err)
	}
	if err = p.processEvent(ctx, sandbox, retryTwo[0]); err != nil {
		t.Fatalf("recover durable result and ACK redelivery: %v", err)
	}
	if attempts, effects := sandbox.attempts.Load(), sandbox.effects.Load(); attempts != 2 || effects != 1 {
		t.Fatalf("idempotent sink invariant failed: sandbox_attempts=%d external_effects=%d", attempts, effects)
	}
	if err = p.db.QueryRow(ctx, `
		SELECT status FROM webhook_settlement
		WHERE tenant_id=$1::uuid AND idempotency_key=$2
	`, tenant, key).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "ACKED" {
		t.Fatalf("expected ACKED state, got %s", state)
	}
	var resultHash []byte
	if err = p.db.QueryRow(ctx, `
		SELECT result_hash FROM settlement_results
		WHERE tenant_id=$1::uuid AND idempotency_key=$2
	`, tenant, key).Scan(&resultHash); err != nil {
		t.Fatal(err)
	}
	if len(resultHash) != 32 {
		t.Fatalf("expected SHA-256 result hash, got %d bytes", len(resultHash))
	}
	var settled, stillReserved int64
	if err = p.db.QueryRow(ctx, `
		SELECT settled_units, reserved_units FROM tenant_capacity_shards
		WHERE tenant_id=$1::uuid AND shard_no=$2
	`, tenant, shard).Scan(&settled, &stillReserved); err != nil {
		t.Fatal(err)
	}
	if settled != 1 || stillReserved != 0 {
		t.Fatalf("expected actual usage settled and buffer released; settled=%d reserved=%d", settled, stillReserved)
	}

	overCapacityKey := ""
	for i := 0; i < 10000; i++ {
		candidate := fmt.Sprintf("over-capacity-key-%04d", i)
		if shardForKey(secret, tenant, candidate) == shard {
			overCapacityKey = candidate
			break
		}
	}
	if overCapacityKey == "" {
		t.Fatal("could not find a test idempotency key for the same shard")
	}
	overBody := []byte(`{"kind":"capacity-test","resource_units":1}`)
	overTS := fmt.Sprintf("%d", time.Now().Unix())
	overSig := signature(secret, overTS, tenant, overCapacityKey, overBody)
	over := send(overCapacityKey, overTS, overBody, overSig)
	if over.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected settlement capacity backpressure 503, got %d: %s", over.Code, over.Body.String())
	}
	if over.Header().Get("Retry-After") != "1" {
		t.Fatal("backpressure response must include Retry-After")
	}
	var rejectedCount int
	if err = p.db.QueryRow(ctx, `
		SELECT count(*) FROM webhook_settlement
		WHERE tenant_id=$1::uuid AND idempotency_key=$2
	`, tenant, overCapacityKey).Scan(&rejectedCount); err != nil {
		t.Fatal(err)
	}
	if rejectedCount != 0 {
		t.Fatal("over-capacity admission must roll back the settlement row")
	}
}
