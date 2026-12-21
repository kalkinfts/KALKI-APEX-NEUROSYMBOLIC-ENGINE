package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
)

const (
	maxPayloadBytes = (1 << 20) - 4096
	maxResultBytes  = 1 << 20
	signatureWindow = 5 * time.Minute
	streamName      = "AI_EGRESS_SUBSTRATE"
	subjectPrefix   = "webhooks.inbound."
	consumerName    = "AI_WEBHOOK_INBOUND_V1"
)

var tenantUUIDPattern = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
var idempotencyKeyPattern = regexp.MustCompile("^[A-Za-z0-9._:-]{16,200}$")
var dnsLabelPattern = regexp.MustCompile("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
var keyIDPattern = regexp.MustCompile("^[A-Za-z0-9._:-]{1,128}$")

type Config struct {
	DatabaseURL          string
	WebhookKeyID         string
	NATSURL              string
	Secret               []byte
	HTTPAddr             string
	RunscPath            string
	RootFS               string
	RunscRoot            string
	JobRoot              string
	CNIConfigPath        string
	CNIPluginDir         string
	IPPath               string
	NetNSDir             string
	EgressSigningKeyPath string
	EgressKeyID          string
	EgressTokenTTL       time.Duration
}

type EventAuth struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type Event struct {
	SchemaVersion  string          `json:"schema_version"`
	ID             string          `json:"event_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Tenant         string          `json:"tenant_id"`
	Producer       string          `json:"producer"`
	EventType      string          `json:"event_type"`
	OccurredAt     time.Time       `json:"occurred_at"`
	PayloadHash    string          `json:"payload_sha256"`
	Payload        json.RawMessage `json:"payload"`
	Auth           EventAuth       `json:"auth"`
}

type Plane struct {
	cfg            Config
	db             *pgxpool.Pool
	nc             *nats.Conn
	js             nats.JetStreamContext
	log            *slog.Logger
	workerID       string
	ackFn          func(*nats.Msg) error
	afterSandboxFn func(Event, []byte) error
}

var ErrExecutionLeased = errors.New("event execution is currently leased by another worker")

func loadConfig() (Config, error) {
	required := func(k string) (string, error) {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" { return "", fmt.Errorf("%s is required", k) }
		return v, nil
	}
	db, err := required("DATABASE_URL")
	if err != nil { return Config{}, err }
	natsURL, err := required("NATS_URL")
	if err != nil { return Config{}, err }
	secret, err := required("WEBHOOK_HMAC_SECRET")
	if err != nil { return Config{}, err }
	if len(secret) < 32 { return Config{}, errors.New("WEBHOOK_HMAC_SECRET must contain at least 32 bytes") }
	rootfs, err := required("KALKI_ROOTFS")
	if err != nil { return Config{}, err }
	if info, statErr := os.Stat(rootfs); statErr != nil || !info.IsDir() {
		return Config{}, fmt.Errorf("configured rootfs is not a directory: %s", rootfs)
	}
	cniConfig := envOr("KALKI_CNI_CONFIG", "/etc/cni/net.d/10-kalki-egress.conflist")
	cniPlugins := envOr("CNI_PLUGIN_DIR", "/opt/cni/bin")
	ipPath := envOr("IP_PATH", "/usr/sbin/ip")
	netnsDir := envOr("NETNS_DIR", "/var/run/netns")
	keyPath, err := required("KALKI_EGRESS_SIGNING_KEY")
	if err != nil { return Config{}, err }
	keyInfo, err := os.Stat(keyPath)
	if err != nil || !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm()&0077 != 0 {
		return Config{}, errors.New("KALKI_EGRESS_SIGNING_KEY must be a regular host file with mode 0600")
	}
	if info, statErr := os.Stat(cniConfig); statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return Config{}, fmt.Errorf("CNI config is missing or group/world writable: %s", cniConfig)
	}
	if info, statErr := os.Stat(cniPlugins); statErr != nil || !info.IsDir() {
		return Config{}, fmt.Errorf("CNI plugin directory is unavailable: %s", cniPlugins)
	}
	for _, plugin := range []string{"bridge", "loopback", "host-local"} {
		info, statErr := os.Stat(filepath.Join(cniPlugins, plugin))
		if statErr != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
			return Config{}, fmt.Errorf("required CNI plugin is unavailable or not executable: %s", plugin)
		}
	}
	if info, statErr := os.Stat(ipPath); statErr != nil || info.IsDir() || info.Mode().Perm()&0111 == 0 {
		return Config{}, fmt.Errorf("iproute2 binary is unavailable or not executable: %s", ipPath)
	}
	for _, p := range []string{
		filepath.Join(rootfs, "usr/local/bin/kalki-connector"),
		filepath.Join(rootfs, "usr/bin/python3"),
		filepath.Join(rootfs, "usr/local/lib/kalki/fetch_client.py"),
		filepath.Join(rootfs, "run/kalki/input.json"),
		filepath.Join(rootfs, "run/kalki/out"),
	} {
		if _, statErr := os.Stat(p); statErr != nil {
			return Config{}, fmt.Errorf("connector rootfs missing required path %s: %w", p, statErr)
		}
	}
	webhookKeyID := envOr("WEBHOOK_HMAC_KEY_ID", "webhook-hmac-v1")
	if !keyIDPattern.MatchString(webhookKeyID) {
		return Config{}, errors.New("WEBHOOK_HMAC_KEY_ID must be 1-128 safe identifier characters")
	}
	return Config{
		DatabaseURL: db, NATSURL: natsURL, Secret: []byte(secret),
		WebhookKeyID: webhookKeyID,
		HTTPAddr: envOr("HTTP_ADDR", "127.0.0.1:8080"),
		RunscPath: envOr("RUNSC_PATH", "/usr/bin/runsc"),
		RootFS: rootfs, RunscRoot: envOr("RUNSC_STATE_ROOT", "/var/lib/kalki/runsc"),
		JobRoot: envOr("JOB_ROOT", "/var/lib/kalki/jobs"),
		CNIConfigPath: cniConfig, CNIPluginDir: cniPlugins, IPPath: ipPath, NetNSDir: netnsDir,
		EgressSigningKeyPath: keyPath, EgressKeyID: envOr("KALKI_EGRESS_KID", "kalki-egress-01"),
		EgressTokenTTL: 5 * time.Minute,
	}, nil
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" { return v }
	return fallback
}

func NewPlane(ctx context.Context, cfg Config) (*Plane, error) {
	db, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil { return nil, fmt.Errorf("connect postgres: %w", err) }
	if err = db.Ping(ctx); err != nil { db.Close(); return nil, fmt.Errorf("ping postgres: %w", err) }
	nc, err := nats.Connect(cfg.NATSURL, nats.Name("KALKI ingress plane"), nats.Timeout(5*time.Second))
	if err != nil { db.Close(); return nil, fmt.Errorf("connect NATS: %w", err) }
	js, err := nc.JetStream()
	if err != nil { nc.Close(); db.Close(); return nil, fmt.Errorf("open JetStream: %w", err) }
	var workerBytes [16]byte
	if _, err = rand.Read(workerBytes[:]); err != nil {
		nc.Close()
		db.Close()
		return nil, fmt.Errorf("generate worker identity: %w", err)
	}
	p := &Plane{
		cfg: cfg, db: db, nc: nc, js: js,
		log: slog.New(slog.NewJSONHandler(os.Stdout, nil)),
		workerID: hex.EncodeToString(workerBytes[:]),
	}
	if err = p.ensureStream(); err != nil { p.Close(); return nil, err }
	return p, nil
}

func (p *Plane) Close() {
	if p.nc != nil { _ = p.nc.Drain(); p.nc.Close() }
	if p.db != nil { p.db.Close() }
}

func (p *Plane) ensureStream() error {
	requiredSubjects := []string{"egress.scrape.>", "egress.webhook.>", "egress.api.>", "webhooks.inbound.>"}
	info, err := p.js.StreamInfo(streamName)
	if errors.Is(err, nats.ErrStreamNotFound) {
		if envOr("KALKI_ALLOW_DEV_STREAM_BOOTSTRAP", "false") != "true" {
			return fmt.Errorf("required production stream %s is missing; provision it from infra/nats/egress-stream.json", streamName)
		}
		replicas, parseErr := strconv.Atoi(envOr("NATS_DEV_REPLICAS", "1"))
		if parseErr != nil || replicas != 1 { return errors.New("development stream bootstrap only supports one replica") }
		_, err = p.js.AddStream(&nats.StreamConfig{
			Name: streamName, Subjects: requiredSubjects,
			Retention: nats.WorkQueuePolicy, Storage: nats.FileStorage, Replicas: replicas,
			MaxConsumers: 64, MaxAge: 7 * 24 * time.Hour, MaxBytes: 10 << 30, MaxMsgs: 1_200_000,
			MaxMsgSize: 2 << 20, Duplicates: 5 * time.Minute,
			Discard: nats.DiscardNew, DenyDelete: true, DenyPurge: true,
		})
		if err != nil { return fmt.Errorf("create development JetStream stream: %w", err) }
		info, err = p.js.StreamInfo(streamName)
	}
	if err != nil { return fmt.Errorf("inspect JetStream stream: %w", err) }
	replicaDefault := "3"
	if envOr("KALKI_ALLOW_DEV_STREAM_BOOTSTRAP", "false") == "true" {
		replicaDefault = "1"
	}
	expectedReplicas, parseErr := strconv.Atoi(envOr("NATS_EXPECTED_REPLICAS", replicaDefault))
	if parseErr != nil || info.Config.Replicas != expectedReplicas {
		return fmt.Errorf("JetStream replica mismatch: got %d, expected %s", info.Config.Replicas, envOr("NATS_EXPECTED_REPLICAS", "3"))
	}
	if info.Config.Retention != nats.WorkQueuePolicy || info.Config.Storage != nats.FileStorage {
		return errors.New("JetStream stream must use file-backed work-queue retention")
	}
	if info.Config.MaxMsgSize < 2<<20 || info.Config.MaxBytes < 10<<30 ||
		info.Config.MaxMsgs < 1_200_000 || info.Config.MaxConsumers < 64 ||
		info.Config.MaxAge < 7*24*time.Hour || info.Config.Duplicates < 5*time.Minute {
		return errors.New("JetStream stream limits are below the KALKI ingress contract")
	}
	if info.Config.Discard != nats.DiscardNew || !info.Config.DenyDelete || !info.Config.DenyPurge {
		return errors.New("JetStream stream must reject new messages at capacity and deny delete/purge")
	}
	for _, required := range requiredSubjects {
		found := false
		for _, subject := range info.Config.Subjects { if subject == required { found = true; break } }
		if !found { return fmt.Errorf("JetStream stream %s is missing subject %s", streamName, required) }
	}
	return nil
}

func signature(secret []byte, timestamp, tenant, key string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp)); _, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(tenant)); _, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(key)); _, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func eventUUID(tenant, key string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + key))
	b := append([]byte(nil), sum[:16]...)
	b[6] = (b[6] & 0x0f) | 0x80
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func shardForKey(secret []byte, tenant, key string) int16 {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(tenant + "\x00" + key))
	return int16(mac.Sum(nil)[0] % 64)
}

func requestedResourceUnits(body []byte) (int64, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil { return 0, errors.New("payload must be a JSON object") }
	raw, ok := object["resource_units"]
	if !ok { return 1, nil }
	var units int64
	if err := json.Unmarshal(raw, &units); err != nil || units < 1 || units > 1_000_000 {
		return 0, errors.New("resource_units must be an integer from 1 to 1000000")
	}
	return units, nil
}

func (p *Plane) webhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenant := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Kalki-Tenant")))
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	ts := strings.TrimSpace(r.Header.Get("X-Kalki-Timestamp"))
	sig := strings.TrimSpace(r.Header.Get("X-Kalki-Signature"))
	if !tenantUUIDPattern.MatchString(tenant) || !idempotencyKeyPattern.MatchString(key) {
		http.Error(w, "tenant must be a UUID and idempotency key must be 16-200 characters", http.StatusBadRequest)
		return
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || strconv.FormatInt(unix, 10) != ts {
		http.Error(w, "invalid canonical Unix timestamp", http.StatusUnauthorized)
		return
	}
	delta := time.Since(time.Unix(unix, 0))
	if delta > signatureWindow || delta < -signatureWindow {
		http.Error(w, "signature timestamp outside allowed window", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPayloadBytes))
	if err != nil {
		http.Error(w, "payload exceeds the 1 MiB envelope budget or cannot be read", http.StatusRequestEntityTooLarge)
		return
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		http.Error(w, "body must be valid UTF-8 JSON", http.StatusBadRequest)
		return
	}
	payload := bytes.TrimSpace(body)
	if err = validateJSONNoDuplicateKeys(payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	units, err := requestedResourceUnits(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	expectedSignature := signature(p.cfg.Secret, ts, tenant, key, body)
	expected, err := hex.DecodeString(expectedSignature)
	actual, decodeErr := hex.DecodeString(sig)
	if err != nil || decodeErr != nil || !hmac.Equal(expected, actual) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	eventID := eventUUID(tenant, key)
	payloadHash := sha256.Sum256(payload)
	event := Event{
		SchemaVersion: "1.0.0",
		ID: eventID,
		IdempotencyKey: key,
		Tenant: tenant,
		Producer: "kalki-ingress-plane",
		EventType: "webhook.inbound.received",
		OccurredAt: time.Unix(unix, 0).UTC(),
		PayloadHash: hex.EncodeToString(payloadHash[:]),
		Payload: json.RawMessage(payload),
		Auth: EventAuth{
			Algorithm: "HMAC-SHA256",
			KeyID: p.cfg.WebhookKeyID,
		},
	}
	event.Auth.Signature = eventEnvelopeSignature(p.cfg.Secret, event)
	if err = validateEventEnvelope(p.cfg.Secret, p.cfg.WebhookKeyID, event); err != nil {
		http.Error(w, "canonical event envelope validation failed", http.StatusInternalServerError)
		return
	}
	envelope, err := event.EncodeEnvelope()
	if err != nil {
		http.Error(w, "event envelope encoding failed", http.StatusInternalServerError)
		return
	}
	shard := shardForKey(p.cfg.Secret, tenant, key)
	subject := subjectPrefix + tenant
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback(ctx)
	var outcome string
	err = tx.QueryRow(ctx, "SELECT admit_and_stage($1::uuid,$2,$3::uuid,$4,$5::jsonb,$6,$7,$8,$9::bytea)",
		tenant, key, eventID, payloadHash[:], string(payload), units, shard, subject, []byte(envelope)).Scan(&outcome)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Message {
			case "CAPACITY_EXCEEDED":
				w.Header().Set("Retry-After", "1")
				http.Error(w, "admission backpressure: tenant settlement capacity reached", http.StatusServiceUnavailable)
				return
			case "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH":
				http.Error(w, "idempotency key was reused with a different payload", http.StatusConflict)
				return
			case "INVALID_ADMISSION_INPUT":
				http.Error(w, "invalid admission input", http.StatusBadRequest)
				return
			}
		}
		http.Error(w, "durable admission failed", http.StatusServiceUnavailable)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		http.Error(w, "durable admission commit failed", http.StatusServiceUnavailable)
		return
	}
	status := "accepted"
	if outcome == "DUPLICATE_NOOP" {
		status = "already_accepted"
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"event_id": eventID, "status": status})
}

func consumeJSONValue(decoder *json.Decoder, token json.Token, depth int) error {
	if depth > 128 {
		return errors.New("JSON nesting exceeds the 128-level safety limit")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			valueToken, err := decoder.Token()
			if err != nil {
				return err
			}
			if err = consumeJSONValue(decoder, valueToken, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("malformed JSON object")
		}
	case '[':
		for decoder.More() {
			valueToken, err := decoder.Token()
			if err != nil {
				return err
			}
			if err = consumeJSONValue(decoder, valueToken, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("malformed JSON array")
		}
	default:
		return errors.New("unexpected JSON closing delimiter")
	}
	return nil
}

func validateJSONNoDuplicateKeys(raw []byte) error {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("payload must be valid UTF-8 JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("payload must be a JSON object")
	}
	if err = consumeJSONValue(decoder, first, 0); err != nil {
		return err
	}
	if _, err = decoder.Token(); err != io.EOF {
		return errors.New("payload contains trailing JSON data")
	}
	return nil
}

func appendEventJSONField(buf *bytes.Buffer, name string, value any) error {
	if buf.Len() > 1 {
		buf.WriteByte(',')
	}
	key, err := json.Marshal(name)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	buf.Write(key)
	buf.WriteByte(':')
	buf.Write(encoded)
	return nil
}

func (e Event) EncodeEnvelope() ([]byte, error) {
	if len(e.Payload) == 0 || !bytes.Equal(bytes.TrimSpace(e.Payload), e.Payload) {
		return nil, errors.New("event payload must be a trimmed JSON object")
	}
	if err := validateJSONNoDuplicateKeys(e.Payload); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	fields := []struct {
		name  string
		value any
	}{
		{"schema_version", e.SchemaVersion},
		{"event_id", e.ID},
		{"idempotency_key", e.IdempotencyKey},
		{"tenant_id", e.Tenant},
		{"producer", e.Producer},
		{"event_type", e.EventType},
		{"occurred_at", e.OccurredAt},
		{"payload_sha256", e.PayloadHash},
	}
	for _, field := range fields {
		if err := appendEventJSONField(&buf, field.name, field.value); err != nil {
			return nil, err
		}
	}
	if buf.Len() > 1 {
		buf.WriteByte(',')
	}
	payloadKey, _ := json.Marshal("payload")
	buf.Write(payloadKey)
	buf.WriteByte(':')
	buf.Write(e.Payload)
	if err := appendEventJSONField(&buf, "auth", e.Auth); err != nil {
		return nil, err
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func eventEnvelopeSignature(secret []byte, e Event) string {
	mac := hmac.New(sha256.New, secret)
	message := strings.Join([]string{
		"kalki-event-envelope-v1",
		e.SchemaVersion,
		e.ID,
		e.IdempotencyKey,
		e.Tenant,
		e.Producer,
		e.EventType,
		strconv.FormatInt(e.OccurredAt.Unix(), 10),
		e.PayloadHash,
		e.Auth.Algorithm,
		e.Auth.KeyID,
	}, "\x00")
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func validateEventEnvelope(secret []byte, keyID string, e Event) error {
	if e.SchemaVersion != "1.0.0" || e.Producer != "kalki-ingress-plane" ||
		e.EventType != "webhook.inbound.received" {
		return errors.New("unsupported canonical event identity")
	}
	if !tenantUUIDPattern.MatchString(e.Tenant) || !idempotencyKeyPattern.MatchString(e.IdempotencyKey) ||
		e.ID != eventUUID(e.Tenant, e.IdempotencyKey) || e.OccurredAt.IsZero() {
		return errors.New("canonical event identifiers or timestamp are invalid")
	}
	if e.Auth.Algorithm != "HMAC-SHA256" || keyID == "" || e.Auth.KeyID != keyID {
		return errors.New("canonical event authentication metadata is invalid")
	}
	if len(e.Payload) == 0 || !bytes.Equal(bytes.TrimSpace(e.Payload), e.Payload) {
		return errors.New("canonical event payload has invalid outer whitespace")
	}
	if err := validateJSONNoDuplicateKeys(e.Payload); err != nil {
		return err
	}
	if _, err := requestedResourceUnits(e.Payload); err != nil {
		return err
	}
	payloadHash := sha256.Sum256(e.Payload)
	if e.PayloadHash != hex.EncodeToString(payloadHash[:]) {
		return errors.New("canonical event payload digest mismatch")
	}
	expectedBytes, _ := hex.DecodeString(eventEnvelopeSignature(secret, e))
	actualBytes, err := hex.DecodeString(e.Auth.Signature)
	if err != nil || !hmac.Equal(expectedBytes, actualBytes) {
		return errors.New("canonical event signature verification failed")
	}
	return nil
}

func writeJSON(w http.ResponseWriter,status int,v any) {
	w.Header().Set("Content-Type","application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Plane) publishOutbox(ctx context.Context) error {
	tx,err:=p.db.BeginTx(ctx,pgx.TxOptions{}); if err!=nil { return err }; defer tx.Rollback(ctx)
	rows,err:=tx.Query(ctx,"SELECT tenant_id::text,event_id::text,idempotency_key,subject,envelope FROM webhook_outbox WHERE published_at IS NULL AND next_attempt_at<=now() ORDER BY next_attempt_at,created_at LIMIT 100 FOR UPDATE SKIP LOCKED")
	if err!=nil { return err }
	type item struct { tenant,eventID,key,subject string; envelope []byte }
	items:=make([]item,0,100)
	for rows.Next() {
		var x item
		if err=rows.Scan(&x.tenant,&x.eventID,&x.key,&x.subject,&x.envelope); err!=nil { rows.Close(); return err }
		items=append(items,x)
	}
	rows.Close(); if err=rows.Err(); err!=nil { return err }
	var firstPublishErr error
	for _,x:=range items {
		_,pubErr:=p.js.Publish(x.subject,x.envelope,nats.MsgId(x.eventID),nats.Context(ctx))
		if pubErr!=nil {
			_,updateErr:=tx.Exec(ctx,"UPDATE webhook_outbox SET attempts=attempts+1,next_attempt_at=now()+LEAST(interval '60 seconds',interval '1 second'*power(2,LEAST(attempts,6))) WHERE tenant_id=$1::uuid AND event_id=$2::uuid AND published_at IS NULL",x.tenant,x.eventID)
			if updateErr!=nil { return updateErr }
			if firstPublishErr==nil { firstPublishErr=pubErr }
			continue
		}
		var marked bool
		if err=tx.QueryRow(ctx,"SELECT mark_outbox_published($1::uuid,$2::uuid)",x.tenant,x.eventID).Scan(&marked); err!=nil { return err }
		if !marked { return errors.New("outbox PubAck succeeded but durable publish mark was not applied") }
	}
	if err=tx.Commit(ctx); err!=nil { return err }
	return firstPublishErr
}

type Sandbox interface { Execute(context.Context,Event) ([]byte,error) }

type cniNetworkList struct {
	CNIVersion string `json:"cniVersion"`
	Name string `json:"name"`
	Plugins []json.RawMessage `json:"plugins"`
}
type cniPluginCall struct { pluginType,ifName string; config []byte }
type CNIProvisioner struct { cfg Config }

func (c CNIProvisioner) Attach(ctx context.Context,containerID string) (string,func() error,error) {
	if !strings.HasPrefix(containerID,"kalki-") || !tenantUUIDPattern.MatchString(strings.TrimPrefix(containerID,"kalki-")) { return "",nil,errors.New("invalid CNI container ID") }
	if err:=os.MkdirAll(c.cfg.NetNSDir,0755); err!=nil { return "",nil,err }
	netnsName:=containerID; netnsPath:=filepath.Join(c.cfg.NetNSDir,netnsName)
	_ = exec.CommandContext(ctx,c.cfg.IPPath,"netns","del",netnsName).Run()
	if output,err:=exec.CommandContext(ctx,c.cfg.IPPath,"netns","add",netnsName).CombinedOutput(); err!=nil { return "",nil,fmt.Errorf("create sandbox network namespace: %w: %s",err,boundedString(output,2048)) }
	raw,err:=os.ReadFile(c.cfg.CNIConfigPath)
	if err!=nil { _=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run(); return "",nil,err }
	var list cniNetworkList
	if err=json.Unmarshal(raw,&list); err!=nil || list.Name!="kalki-egress" || list.CNIVersion=="" || len(list.Plugins)!=2 {
		_=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run()
		return "",nil,errors.New("CNI config must be reviewed kalki-egress bridge+loopback conflist")
	}
	calls:=make([]cniPluginCall,0,2)
	for _,rawPlugin:=range list.Plugins {
		var plugin map[string]any
		if err=json.Unmarshal(rawPlugin,&plugin); err!=nil { _=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run(); return "",nil,err }
		pluginType,ok:=plugin["type"].(string)
		if !ok || (pluginType!="bridge" && pluginType!="loopback") {
			_=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run()
			return "",nil,fmt.Errorf("unsupported CNI plugin type %q",pluginType)
		}
		plugin["name"]=list.Name; plugin["cniVersion"]=list.CNIVersion
		config,marshalErr:=json.Marshal(plugin)
		if marshalErr!=nil { _=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run(); return "",nil,marshalErr }
		if _,statErr:=os.Stat(filepath.Join(c.cfg.CNIPluginDir,pluginType)); statErr!=nil {
			_=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run()
			return "",nil,fmt.Errorf("CNI plugin %s unavailable: %w",pluginType,statErr)
		}
		ifName:="eth0"; if pluginType=="loopback" { ifName="lo" }
		calls=append(calls,cniPluginCall{pluginType:pluginType,ifName:ifName,config:config})
	}
	if calls[0].pluginType!="bridge" || calls[1].pluginType!="loopback" {
		_=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run()
		return "",nil,errors.New("CNI plugin order must be bridge then loopback")
	}
	added:=make([]cniPluginCall,0,2)
	for _,call:=range calls {
		if err=c.runPlugin(ctx,call,"ADD",containerID,netnsPath); err!=nil {
			_=c.cleanupPlugins(added,containerID,netnsPath)
			_=exec.Command(c.cfg.IPPath,"netns","del",netnsName).Run()
			return "",nil,err
		}
		added=append(added,call)
	}
	var once sync.Once; var cleanupErr error
	cleanup:=func() error {
		once.Do(func(){
			cleanupErr=c.cleanupPlugins(added,containerID,netnsPath)
			if output,delErr:=exec.Command(c.cfg.IPPath,"netns","del",netnsName).CombinedOutput(); delErr!=nil && cleanupErr==nil {
				cleanupErr=fmt.Errorf("delete sandbox network namespace: %w: %s",delErr,boundedString(output,2048))
			}
		})
		return cleanupErr
	}
	return netnsPath,cleanup,nil
}

func (c CNIProvisioner) runPlugin(ctx context.Context,call cniPluginCall,command,containerID,netnsPath string) error {
	cmd:=exec.CommandContext(ctx,filepath.Join(c.cfg.CNIPluginDir,call.pluginType))
	cmd.Stdin=bytes.NewReader(call.config)
	cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","CNI_COMMAND="+command,"CNI_CONTAINERID="+containerID,
		"CNI_NETNS="+netnsPath,"CNI_IFNAME="+call.ifName,"CNI_PATH="+c.cfg.CNIPluginDir,"CNI_ARGS=IgnoreUnknown=1","CNI_CACHE_DIR=/var/lib/cni/cache"}
	output,err:=cmd.CombinedOutput()
	if err!=nil { return fmt.Errorf("CNI %s %s failed: %w: %s",call.pluginType,command,err,boundedString(output,4096)) }
	return nil
}

func (c CNIProvisioner) cleanupPlugins(calls []cniPluginCall,containerID,netnsPath string) error {
	var firstErr error
	ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second); defer cancel()
	for i:=len(calls)-1;i>=0;i-- {
		if err:=c.runPlugin(ctx,calls[i],"DEL",containerID,netnsPath); err!=nil && firstErr==nil { firstErr=err }
	}
	return firstErr
}

func boundedString(b []byte,limit int) string {
	if len(b)>limit { b=b[:limit] }
	return strings.TrimSpace(string(b))
}

func mintEgressToken(cfg Config,event Event) (string,error) {
	var intent struct {
		TargetURL string `json:"target_url"`
		URL string `json:"url"`
		Method string `json:"method"`
	}
	if err:=json.Unmarshal(event.Payload,&intent); err!=nil { return "",fmt.Errorf("decode egress intent: %w",err) }
	target:=strings.TrimSpace(intent.TargetURL); if target=="" { target=strings.TrimSpace(intent.URL) }
	if target=="" { return "",nil }
	if intent.TargetURL!="" && intent.URL!="" && intent.TargetURL!=intent.URL { return "",errors.New("payload target_url and url disagree") }
	u,err:=url.Parse(target)
	if err!=nil || u.Scheme!="https" || u.Hostname()=="" || u.User!=nil || u.Fragment!="" { return "",errors.New("egress target must be an absolute public HTTPS URL") }
	if u.Port()!="" && u.Port()!="443" { return "",errors.New("egress target must use HTTPS port 443") }
	host:=strings.TrimSuffix(strings.ToLower(u.Hostname()),".")
	if !validPublicDNSName(host) { return "",errors.New("egress target hostname is not a permitted public DNS name") }
	method:=strings.ToUpper(strings.TrimSpace(intent.Method)); if method=="" { method="GET" }
	allowed:=map[string]bool{"GET":true,"HEAD":true,"POST":true,"PUT":true,"PATCH":true,"DELETE":true,"OPTIONS":true}
	if !allowed[method] { return "",fmt.Errorf("HTTP method %s is not permitted for egress",method) }
	if cfg.EgressTokenTTL<30*time.Second || cfg.EgressTokenTTL>15*time.Minute { return "",errors.New("egress token TTL must be between 30 seconds and 15 minutes") }
	pemBytes,err:=os.ReadFile(cfg.EgressSigningKeyPath); if err!=nil { return "",fmt.Errorf("read host egress signing key: %w",err) }
	block,_:=pem.Decode(pemBytes); if block==nil { return "",errors.New("egress signing key is not valid PEM") }
	parsed,err:=x509.ParsePKCS8PrivateKey(block.Bytes); if err!=nil { return "",fmt.Errorf("parse Ed25519 signing key: %w",err) }
	privateKey,ok:=parsed.(ed25519.PrivateKey); if !ok || len(privateKey)!=ed25519.PrivateKeySize { return "",errors.New("egress signing key must be Ed25519 PKCS#8") }
	now:=time.Now().Unix()
	header,err:=json.Marshal(map[string]string{"alg":"EdDSA","typ":"JWT","kid":cfg.EgressKeyID}); if err!=nil { return "",err }
	claims,err:=json.Marshal(map[string]any{"iss":"kalki-execution","aud":"kalki-egress","sub":event.IdempotencyKey,
		"tenant_id":event.Tenant,"jti":event.ID,"hosts":[]string{host},"methods":[]string{method},"ports":[]int{443},"nbf":now-1,
		"exp":now+int64(cfg.EgressTokenTTL.Seconds())})
	if err!=nil { return "",err }
	h:=base64.RawURLEncoding.EncodeToString(header); p:=base64.RawURLEncoding.EncodeToString(claims); input:=h+"."+p
	sig:=ed25519.Sign(privateKey,[]byte(input))
	return input+"."+base64.RawURLEncoding.EncodeToString(sig),nil
}

func validPublicDNSName(host string) bool {
	if host=="" || net.ParseIP(host)!=nil || host=="localhost" || strings.HasSuffix(host,".local") ||
		strings.HasSuffix(host,".internal") || strings.HasSuffix(host,".localhost") { return false }
	for _,r:=range host { if r>127 { return false } }
	labels:=strings.Split(host,"."); if len(labels)<2 { return false }
	for _,label:=range labels { if len(label)==0 || len(label)>63 || !dnsLabelPattern.MatchString(label) { return false } }
	return true
}

type SandboxNetwork interface {
	Attach(ctx context.Context,containerID string) (netnsPath string,cleanup func() error,err error)
}

type RunscSandbox struct { cfg Config; network SandboxNetwork; log *slog.Logger }

func (s RunscSandbox) Execute(ctx context.Context,e Event) (result []byte,retErr error) {
	if strings.Contains(e.ID,"/") || strings.Contains(e.ID,string(rune(92))) || !tenantUUIDPattern.MatchString(e.ID) { return nil,errors.New("invalid event id") }
	if s.network==nil { return nil,errors.New("sandbox network provisioner is required") }
	if err:=os.MkdirAll(s.cfg.JobRoot,0700); err!=nil { return nil,err }
	if err:=os.MkdirAll(s.cfg.RunscRoot,0700); err!=nil { return nil,err }
	jobDir,err:=os.MkdirTemp(s.cfg.JobRoot,e.ID+"-"); if err!=nil { return nil,err }; defer os.RemoveAll(jobDir)
	inputDir:=filepath.Join(jobDir,"input"); outputDir:=filepath.Join(jobDir,"output")
	if err=os.Mkdir(inputDir,0700); err!=nil { return nil,err }
	if err=os.Mkdir(outputDir,0700); err!=nil { return nil,err }
	input:=filepath.Join(inputDir,"event.json"); output:=filepath.Join(outputDir,"result.json")
	if err=os.WriteFile(input,e.Payload,0400); err!=nil { return nil,err }
	if err=os.Chmod(input,0444); err!=nil { return nil,err }
	if err=os.Chmod(outputDir,0777); err!=nil { return nil,err }
	for _,required:=range []string{
		filepath.Join(s.cfg.RootFS,"usr/local/bin/kalki-connector"),
		filepath.Join(s.cfg.RootFS,"usr/bin/python3"),
		filepath.Join(s.cfg.RootFS,"usr/local/lib/kalki/fetch_client.py"),
		filepath.Join(s.cfg.RootFS,"run/kalki/input.json"),
		filepath.Join(s.cfg.RootFS,"run/kalki/out"),
	} {
		if _,statErr:=os.Stat(required); statErr!=nil { return nil,fmt.Errorf("connector rootfs missing required path %s: %w",required,statErr) }
	}
	containerID:="kalki-"+e.ID
	_=exec.Command(s.cfg.RunscPath,"--root",s.cfg.RunscRoot,"delete","--force",containerID).Run()
	token,err:=mintEgressToken(s.cfg,e); if err!=nil { return nil,fmt.Errorf("mint scoped egress token: %w",err) }
	netnsPath,cleanupNetwork,err:=s.network.Attach(ctx,containerID)
	if err!=nil { return nil,fmt.Errorf("attach sandbox to governed egress network: %w",err) }
	defer func(){ if cleanupErr:=cleanupNetwork(); cleanupErr!=nil && s.log!=nil { s.log.Error("sandbox CNI cleanup failed","event_id",e.ID,"error",cleanupErr) } }()
	if err=os.Symlink(s.cfg.RootFS,filepath.Join(jobDir,"rootfs")); err!=nil { return nil,err }
	processEnv:=[]string{"PATH=/usr/local/bin:/usr/bin:/bin","HOME=/nonexistent","PYTHONPATH=/usr/local/lib/kalki","KALKI_EGRESS_PROXY=http://10.203.0.1:15001"}
	if token!="" { processEnv=append(processEnv,"KALKI_EGRESS_TOKEN="+token) }
	spec:=map[string]any{
		"ociVersion":"1.0.2",
		"process":map[string]any{
			"terminal":false,"user":map[string]any{"uid":65532,"gid":65532},
			"args":[]string{"/usr/local/bin/kalki-connector","--input","/run/kalki/input.json","--output","/run/kalki/out/result.json"},
			"env":processEnv,"cwd":"/",
			"capabilities":map[string]any{"bounding":[]string{},"effective":[]string{},"inheritable":[]string{},"permitted":[]string{},"ambient":[]string{}},
			"noNewPrivileges":true,
			"rlimits":[]map[string]any{{"type":"RLIMIT_CPU","hard":20,"soft":15},{"type":"RLIMIT_FSIZE","hard":1048576,"soft":1048576},{"type":"RLIMIT_NOFILE","hard":64,"soft":64},{"type":"RLIMIT_NPROC","hard":32,"soft":32}},
		},
		"root":map[string]any{"path":"rootfs","readonly":true},
		"hostname":"kalki-sandbox",
		"mounts":[]map[string]any{
			{"destination":"/proc","type":"proc","source":"proc","options":[]string{"nosuid","noexec","nodev"}},
			{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":[]string{"nosuid","noexec","nodev","size=16m"}},
			{"destination":"/run/kalki/input.json","type":"bind","source":input,"options":[]string{"rbind","ro","nosuid","nodev","noexec"}},
			{"destination":"/run/kalki/out","type":"bind","source":outputDir,"options":[]string{"rbind","rw","nosuid","nodev","noexec"}},
		},
		"linux":map[string]any{
			"namespaces":[]map[string]any{{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"mount"},{"type":"network","path":netnsPath}},
			"resources":map[string]any{"memory":map[string]any{"limit":268435456,"swap":268435456},"cpu":map[string]any{"quota":50000,"period":100000},"pids":map[string]any{"limit":32}},
		},
	}
	configBytes,err:=json.Marshal(spec); if err!=nil { return nil,err }
	if err=os.WriteFile(filepath.Join(jobDir,"config.json"),configBytes,0600); err!=nil { return nil,err }
	run:=exec.CommandContext(ctx,s.cfg.RunscPath,"--root",s.cfg.RunscRoot,"run","--bundle",jobDir,containerID)
	run.Env=[]string{"PATH=/usr/bin:/bin"}
	var stderr limitedBuffer; run.Stderr=&stderr
	if err=run.Run(); err!=nil {
		_=exec.Command(s.cfg.RunscPath,"--root",s.cfg.RunscRoot,"delete","--force",containerID).Run()
		return nil,fmt.Errorf("gVisor execution failed: %w: %s",err,stderr.String())
	}
	_=exec.Command(s.cfg.RunscPath,"--root",s.cfg.RunscRoot,"delete","--force",containerID).Run()
	result,err=os.ReadFile(output); if err!=nil { return nil,err }
	if len(result)>maxResultBytes || !json.Valid(result) { return nil,errors.New("sandbox result exceeds 1 MiB or is invalid JSON") }
	return result,nil
}

type limitedBuffer struct { b []byte }
func (l *limitedBuffer) Write(p []byte) (int,error) {
	n:=len(p); remaining:=64*1024-len(l.b)
	if remaining>0 { if len(p)>remaining { p=p[:remaining] }; l.b=append(l.b,p...) }
	return n,nil
}
func (l *limitedBuffer) String() string { return string(l.b) }

func (p *Plane) processEvent(ctx context.Context,sandbox Sandbox,msg *nats.Msg) error {
	var e Event
	decoder := json.NewDecoder(bytes.NewReader(msg.Data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil {
		return fmt.Errorf("decode canonical event envelope: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("event envelope contains trailing JSON data")
	}
	if err := validateEventEnvelope(p.cfg.Secret, p.cfg.WebhookKeyID, e); err != nil {
		return fmt.Errorf("verify canonical event envelope: %w", err)
	}
	if msg.Subject != subjectPrefix+e.Tenant {
		return errors.New("JetStream subject does not match authenticated tenant")
	}
	var status, storedEventID string
	var storedPayloadHash []byte
	var payloadMatches bool
	err := p.db.QueryRow(ctx,
		"SELECT status,event_id::text,payload_hash,payload=$3::jsonb FROM webhook_settlement WHERE tenant_id=$1::uuid AND idempotency_key=$2",
		e.Tenant, e.IdempotencyKey, string(e.Payload),
	).Scan(&status, &storedEventID, &storedPayloadHash, &payloadMatches)
	if err != nil {
		return fmt.Errorf("load settlement state: %w", err)
	}
	payloadHash := sha256.Sum256(e.Payload)
	if storedEventID != e.ID || !payloadMatches || !hmac.Equal(storedPayloadHash, payloadHash[:]) {
		return errors.New("JetStream envelope does not match durable admission ledger")
	}
	switch status {
	case "ACKED":
		return p.ackMessage(msg)
	case "FAILED":
		return msg.Term()
	case "EXECUTED":
		if err = p.ackMessage(msg); err != nil {
			return err
		}
		var marked bool
		if err = p.db.QueryRow(ctx, "SELECT mark_consumer_acked($1::uuid,$2)", e.Tenant, e.IdempotencyKey).Scan(&marked); err != nil {
			p.log.Error("consumer ACK ledger update failed after broker ACK", "event_id", e.ID, "error", err)
		}
		return nil
	case "PUBLISHED", "EXECUTING":
		var claimed bool
		if err = p.db.QueryRow(ctx, "SELECT claim_execution($1::uuid,$2,$3,60)", e.Tenant, e.IdempotencyKey, p.workerID).Scan(&claimed); err != nil {
			return fmt.Errorf("claim exclusive execution lease: %w", err)
		}
		if !claimed {
			return ErrExecutionLeased
		}
	default:
		return fmt.Errorf("event is not executable in settlement state %q", status)
	}
	execCtx,cancel:=context.WithTimeout(ctx,40*time.Second); defer cancel()
	result,err:=sandbox.Execute(execCtx,e); if err!=nil { return err }
	if len(result)>maxResultBytes || !json.Valid(result) { return errors.New("sandbox result is oversized or invalid JSON") }
	if p.afterSandboxFn != nil {
		if err := p.afterSandboxFn(e, result); err != nil {
			return fmt.Errorf("post-execution checkpoint: %w", err)
		}
	}
	hash:=sha256.Sum256(result)
	var outcome string
	err=p.db.QueryRow(ctx,"SELECT settle_execution($1::uuid,$2,$3,$4,$5::jsonb)",e.Tenant,e.IdempotencyKey,p.workerID,hash[:],string(result)).Scan(&outcome)
	if err!=nil { return fmt.Errorf("persist settlement result: %w",err) }
	if outcome!="SETTLED" && outcome!="DUPLICATE_NOOP" { return fmt.Errorf("unexpected settlement outcome %q",outcome) }
	if err=p.ackMessage(msg); err!=nil { return fmt.Errorf("JetStream ACK failed after durable settlement: %w",err) }
	var marked bool
	if err=p.db.QueryRow(ctx,"SELECT mark_consumer_acked($1::uuid,$2)",e.Tenant,e.IdempotencyKey).Scan(&marked); err!=nil { p.log.Error("consumer ACK ledger update failed after broker ACK","event_id",e.ID,"error",err) }
	return nil
}

func (p *Plane) ackMessage(msg *nats.Msg) error {
	if p.ackFn != nil {
		return p.ackFn(msg)
	}
	return msg.Ack()
}

func (p *Plane) runOutbox(ctx context.Context) {
	ticker:=time.NewTicker(100*time.Millisecond); defer ticker.Stop()
	for {
		select {
		case <-ctx.Done(): return
		case <-ticker.C:
			workCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
			if err:=p.publishOutbox(workCtx); err!=nil { p.log.Error("outbox publish failed","error",err) }
			cancel()
		}
	}
}

func eventIDFromBytes(data []byte) string {
	var e Event
	if err:=json.Unmarshal(data,&e); err!=nil { return "" }
	return e.ID
}

func (p *Plane) runWorker(ctx context.Context) error {
	sub,err:=p.js.PullSubscribe(subjectPrefix+">",consumerName,nats.BindStream(streamName),nats.ManualAck(),nats.AckWait(60*time.Second),nats.MaxDeliver(8),nats.MaxAckPending(64))
	if err!=nil { return fmt.Errorf("bind durable pull consumer: %w",err) }
	sandbox:=RunscSandbox{cfg:p.cfg,network:CNIProvisioner{cfg:p.cfg},log:p.log}
	for {
		if err=ctx.Err(); err!=nil { return err }
		msgs,fetchErr:=sub.Fetch(16,nats.MaxWait(time.Second))
		if fetchErr!=nil && !errors.Is(fetchErr,nats.ErrTimeout) { return fetchErr }
		var wg sync.WaitGroup
		for _,msg:=range msgs {
			wg.Add(1)
			go func(message *nats.Msg) {
				defer wg.Done()
				workCtx,cancel:=context.WithTimeout(ctx,45*time.Second); defer cancel()
				if processErr:=p.processEvent(workCtx,sandbox,message); processErr!=nil {
					if errors.Is(processErr, ErrExecutionLeased) {
						_ = message.NakWithDelay(15 * time.Second)
						return
					}
					meta,metaErr:=message.Metadata()
					if metaErr==nil && meta.NumDelivered>=8 {
						var e Event
						if jsonErr:=json.Unmarshal(message.Data,&e); jsonErr==nil {
							var terminal bool
							stateErr:=p.db.QueryRow(ctx,"SELECT mark_terminal_failure($1::uuid,$2,$3)",e.Tenant,e.IdempotencyKey,processErr.Error()).Scan(&terminal)
							if stateErr!=nil {
								p.log.Error("failed to mark terminal event","event_id",e.ID,"error",stateErr)
								_=message.NakWithDelay(15*time.Second)
								return
							}
							if terminal {
								p.log.Error("event reached delivery ceiling; reservation retained for review","event_id",e.ID,"error",processErr)
								_=message.Term()
							} else {
								_=message.NakWithDelay(15*time.Second)
							}
						} else {
							_=message.Term()
						}
					} else {
						p.log.Error("sandbox job failed; scheduling retry","error",processErr)
						_=message.NakWithDelay(15*time.Second)
					}
				}
			}(msg)
		}
		wg.Wait()
	}
}

func main() {
	cfg,err:=loadConfig()
	if err!=nil { slog.Error("configuration invalid","error",err); os.Exit(2) }
	ctx,cancel:=context.WithCancel(context.Background()); defer cancel()
	p,err:=NewPlane(ctx,cfg)
	if err!=nil { slog.Error("startup failed","error",err); os.Exit(1) }
	defer p.Close()
	if err=p.db.Ping(ctx); err!=nil { slog.Error("database unavailable","error",err); os.Exit(1) }
	mux:=http.NewServeMux()
	mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){
		if p.nc.Status()!=nats.CONNECTED { http.Error(w,"nats unavailable",503); return }
		if err:=p.db.Ping(r.Context()); err!=nil { http.Error(w,"postgres unavailable",503); return }
		w.WriteHeader(http.StatusOK); _,_=w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/v1/events",p.webhook)
	server:=&http.Server{Addr:cfg.HTTPAddr,Handler:mux,ReadHeaderTimeout:3*time.Second,ReadTimeout:10*time.Second,WriteTimeout:10*time.Second,IdleTimeout:60*time.Second,MaxHeaderBytes:16<<10}
	go p.runOutbox(ctx)
	go func(){ if workerErr:=p.runWorker(ctx); workerErr!=nil && !errors.Is(workerErr,context.Canceled) { p.log.Error("worker stopped","error",workerErr); cancel() } }()
	go func(){ <-ctx.Done(); shutdownCtx,shutdownCancel:=context.WithTimeout(context.Background(),5*time.Second); defer shutdownCancel(); _=server.Shutdown(shutdownCtx) }()
	p.log.Info("KALKI ingress plane starting","addr",cfg.HTTPAddr)
	if err=server.ListenAndServe(); err!=nil && !errors.Is(err,http.ErrServerClosed) { slog.Error("HTTP server failed","error",err); os.Exit(1) }
}
