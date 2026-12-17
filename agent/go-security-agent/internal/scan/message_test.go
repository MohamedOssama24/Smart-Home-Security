package scan

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"shsc/agent/internal/identity"
	"shsc/agent/internal/queue"
)

// [MOCK] message jobs signed with a test key.
func messagePayload(mutate func(map[string]any)) map[string]any {
	job := map[string]any{
		"schemaVersion": 1, "kind": MessageKind, "messageId": "m1", "agentId": testAgent, "homeId": "h1",
		"channel": ChannelHANotify, "target": "mock_tv", "title": "SHSC", "message": "Cena pronta",
		"targets":   []map[string]any{{"networkId": "n1", "cidr": "192.168.70.0/24"}},
		"issuedAt":  time.Now().UTC().Format(time.RFC3339),
		"expiresAt": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	if mutate != nil {
		mutate(job)
	}
	return job
}

func TestVerifyMessage(t *testing.T) {
	priv, pub := testKey(t)
	m, ok, err := VerifyMessage(sign(t, priv, messagePayload(nil)), pub, testAgent, time.Now())
	if !ok || err != nil || m.Target != "mock_tv" || len(m.Prefixes) != 1 {
		t.Fatalf("ok %v err %v job %+v", ok, err, m)
	}
	// a scan job is not a message job; a forged signature is never a message job
	if _, ok, _ := VerifyMessage(sign(t, priv, jobPayload(nil)), pub, testAgent, time.Now()); ok {
		t.Fatal("scan job taken as a message")
	}
	other, _ := testKey(t)
	if _, ok, _ := VerifyMessage(sign(t, other, messagePayload(nil)), pub, testAgent, time.Now()); ok {
		t.Fatal("message with a foreign signature accepted")
	}
	refused := []func(map[string]any){
		func(j map[string]any) { j["agentId"] = "another" },
		func(j map[string]any) { j["expiresAt"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) },
		func(j map[string]any) { j["targets"] = []map[string]any{{"networkId": "n", "cidr": "8.8.8.0/24"}} },
		func(j map[string]any) { j["targets"] = []map[string]any{} },
		func(j map[string]any) { j["schemaVersion"] = 9 },
	}
	for i, mutate := range refused {
		if _, ok, err := VerifyMessage(sign(t, priv, messagePayload(mutate)), pub, testAgent, time.Now()); !ok || err == nil {
			t.Fatalf("case %d: ok %v err %v", i, ok, err)
		}
	}
}

func TestMessagesAreDisabledByDefault(t *testing.T) {
	store := identity.Store{Dir: t.TempDir()}
	if DeviceControl(store) != nil {
		t.Fatal("device control enabled without the owner")
	}
	if code := messageSender(store)(context.Background(), MessageJob{Channel: ChannelHANotify}); code != ErrMessagesDisabled {
		t.Fatalf("code %q", code)
	}
	if err := SaveControl(store, ControlConfig{Messages: true}); err != nil {
		t.Fatal(err)
	}
	// enabled, but without Home Assistant there is no channel
	if DeviceControl(store) != nil {
		t.Fatal("HA_NOTIFY without Home Assistant")
	}
	if code := messageSender(store)(context.Background(), MessageJob{Channel: "SMART_TV_DIRECT"}); code != ErrUnknownChannel {
		t.Fatalf("code %q", code)
	}
}

func TestDeliveredOutcomeIsQueued(t *testing.T) {
	q, err := queue.Open(filepath.Join(t.TempDir(), "q.db"), queue.DefaultMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	w := New(Options{Queue: q, Messages: func(context.Context, MessageJob) string { return "NOTIFY_SERVICE_MISSING" }})
	// no session: flush fails after the outcome is safely queued
	func() {
		defer func() { _ = recover() }()
		_ = w.deliver(context.Background(), MessageJob{MessageID: "m1"})
	}()
	items, err := q.Peek(context.Background(), uploadKind, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("items %d %v", len(items), err)
	}
	var u upload
	_ = json.Unmarshal(items[0].Payload, &u)
	if u.Op != "message" || u.MessageID != "m1" || u.Status != "FAILED" || u.ErrorCode != "NOTIFY_SERVICE_MISSING" {
		t.Fatalf("upload %+v", u)
	}
}
