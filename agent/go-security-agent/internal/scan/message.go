package scan

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"shsc/agent/internal/cloud"
	"shsc/agent/internal/homeassistant"
	"shsc/agent/internal/identity"
)

// Messages shown on the devices (M25 part 1, ADR-084). They are disabled by default: the owner
// enables them on this agent ("shsc-agent messages enable"); the backend sends each message as
// a job signed with the same pinned key as the scan jobs; the agent delivers it only through the
// notify service of Home Assistant named in the job, only if Home Assistant is in the
// authorized networks listed in the job, and reports the outcome.

// MessageKind is the kind of the message jobs (scan jobs have no kind).
const MessageKind = "DEVICE_MESSAGE"

// ChannelHANotify is the only delivery channel of this version.
const ChannelHANotify = "HOME_ASSISTANT_NOTIFY"

// Outcomes reported by the agent besides those of homeassistant.Notify.
const (
	ErrMessagesDisabled = "MESSAGES_DISABLED_ON_AGENT"
	ErrUnknownChannel   = "UNSUPPORTED_CHANNEL"
)

// ControlConfig holds what the owner allowed on this agent.
type ControlConfig struct {
	Messages bool `json:"messages"`
}

// LoadControl returns the settings; nothing saved means everything disabled.
func LoadControl(store identity.Store) (ControlConfig, error) {
	var cfg ControlConfig
	_, err := loadIntegration(store, "control", &cfg)
	return cfg, err
}

// SaveControl stores the settings.
func SaveControl(store identity.Store, cfg ControlConfig) error {
	return saveIntegration(store, "control", cfg)
}

// DeviceControl lists the interactions this agent offers, for the heartbeat: "HA_NOTIFY" when the
// owner enabled the messages and Home Assistant is configured.
func DeviceControl(store identity.Store) []string {
	cfg, err := LoadControl(store)
	if err != nil || !cfg.Messages {
		return nil
	}
	if ha, err := LoadHomeAssistant(store); err != nil || ha == nil {
		return nil
	}
	return []string{"HA_NOTIFY"}
}

// MessageJob is a verified message job.
type MessageJob struct {
	SchemaVersion int    `json:"schemaVersion"`
	Kind          string `json:"kind"`
	MessageID     string `json:"messageId"`
	AgentID       string `json:"agentId"`
	HomeID        string `json:"homeId"`
	Channel       string `json:"channel"`
	Target        string `json:"target"`
	// HADeviceID is the device of Home Assistant of the link: the agent checks again, just
	// before sending, that Home Assistant ties Target to it (ADR-086).
	HADeviceID string    `json:"haDeviceId"`
	Title      string    `json:"title"`
	Message    string    `json:"message"`
	Targets    []Target  `json:"targets"`
	IssuedAt   time.Time `json:"issuedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`

	Prefixes []netip.Prefix `json:"-"`
}

// VerifyMessage checks a job signed by the backend: ok is false when the job is not a message
// job (or its signature is not valid: Verify then reports it as for any job).
func VerifyMessage(signed cloud.SignedJob, pinnedKey, agentID string, now time.Time) (MessageJob, bool, error) {
	payload, err := verifiedPayload(signed, pinnedKey)
	if err != nil {
		return MessageJob{}, false, nil
	}
	var m MessageJob
	if err := json.Unmarshal(payload, &m); err != nil || m.Kind != MessageKind {
		return MessageJob{}, false, nil
	}
	switch {
	case m.SchemaVersion != JobSchemaVersion:
		return m, true, fmt.Errorf("unsupported message job schema version %d", m.SchemaVersion)
	case m.AgentID != agentID:
		return m, true, errors.New("the message is addressed to another agent")
	case !m.ExpiresAt.After(now):
		return m, true, errors.New("the message has expired")
	case m.MessageID == "":
		return m, true, errors.New("the message job has no id")
	case len(m.Targets) == 0 || len(m.Targets) > maxTargets:
		return m, true, errors.New("the message job has no valid list of networks")
	}
	for _, t := range m.Targets {
		prefix, err := netip.ParsePrefix(t.CIDR)
		if err != nil || prefix.Masked() != prefix || !prefix.Addr().IsPrivate() && !prefix.Addr().IsLinkLocalUnicast() {
			return m, true, fmt.Errorf("network %q is not private: message refused", t.CIDR)
		}
		m.Prefixes = append(m.Prefixes, prefix)
	}
	return m, true, nil
}

func verifiedPayload(signed cloud.SignedJob, pinnedKey string) ([]byte, error) {
	key, err := base64.RawURLEncoding.DecodeString(pinnedKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("no valid job signing key is pinned")
	}
	payload, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), payload, signature) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// MessageSender delivers a verified message; it returns "" or the error code.
type MessageSender func(ctx context.Context, m MessageJob) string

// messageSender is the default MessageSender: the settings are read again for each message.
func messageSender(store identity.Store) MessageSender {
	return func(ctx context.Context, m MessageJob) string {
		if m.Channel != ChannelHANotify {
			return ErrUnknownChannel
		}
		control, err := LoadControl(store)
		if err != nil || !control.Messages {
			return ErrMessagesDisabled
		}
		cfg, err := LoadHomeAssistant(store)
		if err != nil || cfg == nil {
			return homeassistant.ErrNotConfigured
		}
		inScope := func(a netip.Addr) bool {
			for _, p := range m.Prefixes {
				if p.Contains(a.Unmap()) {
					return true
				}
			}
			return false
		}
		return homeassistant.Notify(ctx, *cfg, inScope, m.HADeviceID, m.Target, m.Title, m.Message)
	}
}

// deliver sends the message and queues the outcome (delivered to the backend like the results).
func (w *Worker) deliver(ctx context.Context, m MessageJob) error {
	sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	code := w.o.Messages(sendCtx, m)
	cancel()
	status := "SENT"
	if code != "" {
		status = "FAILED"
	}
	// the text of the message is never logged
	w.o.Logger.Info("device message delivered", "messageId", m.MessageID, "status", status, "code", code)
	if err := w.enqueue(context.Background(), "message-"+m.MessageID, upload{Op: "message",
		MessageID: m.MessageID, Status: status, ErrorCode: code}); err != nil {
		return err
	}
	return w.flush(ctx)
}
