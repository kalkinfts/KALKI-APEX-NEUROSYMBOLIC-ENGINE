package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

type deterministicSandbox struct{}

func (deterministicSandbox) Execute(_ context.Context, e Event) ([]byte,error) {
	if !json.Valid(e.Payload) { return nil,fmt.Errorf("sandbox received invalid JSON") }
	return []byte(`{"accepted":true}`),nil
}

func TestWebhookOutboxJetStreamAndCompletion(t *testing.T) {
	dbURL,natsURL:=os.Getenv("DATABASE_URL"),os.Getenv("NATS_URL")
	if dbURL=="" || natsURL=="" { t.Skip("integration test requires PostgreSQL and NATS JetStream") }
	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
	defer cancel()
	secret:=[]byte("integration-test-secret-0123456789abcdef")
	cfg:=Config{DatabaseURL:dbURL,NATSURL:natsURL,Secret:secret,HTTPAddr:"127.0.0.1:0",RunscPath:"/usr/bin/runsc",RootFS:"/",RunscRoot:t.TempDir(),JobRoot:t.TempDir()}
	p,err:=NewPlane(ctx,cfg)
	if err!=nil { t.Fatal(err) }
	defer p.Close()

	tenant:=fmt.Sprintf("integration-%d",time.Now().UnixNano())
	key:="dedupe-key-1"
	body:=[]byte(`{"kind":"integration","value":7}`)
	timestamp:=fmt.Sprintf("%d",time.Now().Unix())
	sig:=signature(secret,timestamp,tenant,key,body)
	request:=func() *httptest.ResponseRecorder {
		req:=httptest.NewRequest(http.MethodPost,"/v1/events",bytes.NewReader(body))
		req.Header.Set("X-Kalki-Tenant",tenant)
		req.Header.Set("Idempotency-Key",key)
		req.Header.Set("X-Kalki-Timestamp",timestamp)
		req.Header.Set("X-Kalki-Signature",sig)
		rec:=httptest.NewRecorder()
		p.webhook(rec,req)
		return rec
	}
	first:=request()
	if first.Code!=http.StatusAccepted { t.Fatalf("first admission status=%d body=%s",first.Code,first.Body.String()) }
	var accepted map[string]string
	if err=json.Unmarshal(first.Body.Bytes(),&accepted); err!=nil { t.Fatal(err) }
	eventID:=accepted["event_id"]
	if len(eventID)!=64 { t.Fatalf("unexpected event id %q",eventID) }
	second:=request()
	if second.Code!=http.StatusAccepted { t.Fatalf("duplicate admission status=%d body=%s",second.Code,second.Body.String()) }
	var duplicate map[string]string
	if err=json.Unmarshal(second.Body.Bytes(),&duplicate); err!=nil { t.Fatal(err) }
	if duplicate["event_id"]!=eventID || duplicate["status"]!="already_accepted" { t.Fatalf("duplicate did not converge: %#v",duplicate) }

	var outboxCount int
	if err=p.db.QueryRow(ctx,"SELECT count(*) FROM webhook_outbox WHERE event_id=$1",eventID).Scan(&outboxCount); err!=nil { t.Fatal(err) }
	if outboxCount!=1 { t.Fatalf("expected exactly one outbox row, got %d",outboxCount) }
	if err=p.publishOutbox(ctx); err!=nil { t.Fatalf("publish transactional outbox: %v",err) }

	durable:=fmt.Sprintf("integration-%d",time.Now().UnixNano())
	sub,err:=p.js.PullSubscribe(subjectName,durable,nats.BindStream(streamName),nats.ManualAck(),nats.AckWait(10*time.Second),nats.MaxDeliver(2),nats.MaxAckPending(2))
	if err!=nil { t.Fatal(err) }
	defer p.js.DeleteConsumer(streamName,durable)
	messages,err:=sub.Fetch(1,nats.MaxWait(3*time.Second))
	if err!=nil { t.Fatalf("fetch JetStream event: %v",err) }
	if len(messages)!=1 { t.Fatalf("expected one JetStream event, got %d",len(messages)) }
	if err=p.processEvent(ctx,deterministicSandbox{},messages[0]); err!=nil { t.Fatalf("process event: %v",err) }

	var status,resultHash string
	if err=p.db.QueryRow(ctx,"SELECT status,result_hash FROM webhook_events WHERE event_id=$1",eventID).Scan(&status,&resultHash); err!=nil { t.Fatal(err) }
	if status!="completed" || resultHash=="" { t.Fatalf("event did not settle: status=%s hash=%s",status,resultHash) }
	if _,err=p.db.Exec(ctx,"UPDATE webhook_capacity SET pending=1,max_pending=1 WHERE id=1"); err!=nil { t.Fatal(err) }
	overCapacityKey:="over-capacity"
	overCapacityTimestamp:=fmt.Sprintf("%d",time.Now().Unix())
	overCapacityBody:=[]byte(`{"kind":"capacity-test"}`)
	overCapacitySignature:=signature(secret,overCapacityTimestamp,tenant,overCapacityKey,overCapacityBody)
	overCapacityRequest:=httptest.NewRequest(http.MethodPost,"/v1/events",bytes.NewReader(overCapacityBody))
	overCapacityRequest.Header.Set("X-Kalki-Tenant",tenant)
	overCapacityRequest.Header.Set("Idempotency-Key",overCapacityKey)
	overCapacityRequest.Header.Set("X-Kalki-Timestamp",overCapacityTimestamp)
	overCapacityRequest.Header.Set("X-Kalki-Signature",overCapacitySignature)
	overCapacityResponse:=httptest.NewRecorder()
	p.webhook(overCapacityResponse,overCapacityRequest)
	if overCapacityResponse.Code!=http.StatusServiceUnavailable { t.Fatalf("expected bounded backpressure 503, got %d: %s",overCapacityResponse.Code,overCapacityResponse.Body.String()) }
	if overCapacityResponse.Header().Get("Retry-After")!="1" { t.Fatal("backpressure response must include Retry-After") }
	var rejectedCount int
	if err=p.db.QueryRow(ctx,"SELECT count(*) FROM webhook_events WHERE tenant=$1 AND idempotency_key=$2",tenant,overCapacityKey).Scan(&rejectedCount); err!=nil { t.Fatal(err) }
	if rejectedCount!=0 { t.Fatal("over-capacity request must roll back its inbox row") }
	if _,err=p.db.Exec(ctx,"UPDATE webhook_capacity SET pending=0,max_pending=10000 WHERE id=1"); err!=nil { t.Fatal(err) }
	if _,err=p.db.Exec(ctx,"DELETE FROM webhook_events WHERE event_id=$1",eventID); err!=nil { t.Fatal(err) }
	if _,err=hex.DecodeString(resultHash); err!=nil { t.Fatalf("result hash is not hexadecimal: %v",err) }
}
