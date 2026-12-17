package homeassistant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Outcomes of Notify ("" means that Home Assistant accepted the message).
const (
	ErrNotConfigured  = "HA_NOT_CONFIGURED"
	ErrServiceMissing = "NOTIFY_SERVICE_MISSING" // the notify service no longer exists in Home Assistant
	ErrRejected       = "HA_REJECTED"            // Home Assistant refused the call
	ErrInvalidMessage = "INVALID_MESSAGE"
)

const (
	maxDomains = 32
	maxTitle   = 60
	maxMessage = 500
)

var (
	domainPattern  = regexp.MustCompile(`^[a-z_]{1,32}$`)
	servicePattern = regexp.MustCompile(`^[a-z0-9_]{1,100}$`)
)

// domains keeps the valid entity domains, sorted, without duplicates.
func domains(raw []string) []string {
	out := []string{}
	for _, d := range raw {
		if domainPattern.MatchString(d) && !contains(out, d) && len(out) < maxDomains {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// notifyServices lists the services of the notify domain (GET /api/services: read-only).
func (c *client) notifyServices(ctx context.Context) (map[string]bool, string) {
	var all []struct {
		Domain   string                     `json:"domain"`
		Services map[string]json.RawMessage `json:"services"`
	}
	if w := c.call(ctx, http.MethodGet, "/api/services", nil, &all); w != "" {
		return nil, w
	}
	out := map[string]bool{}
	for _, d := range all {
		if d.Domain != "notify" {
			continue
		}
		for name := range d.Services {
			if servicePattern.MatchString(name) {
				out[name] = true
			}
		}
	}
	return out, ""
}

// Kinds of evidence that tie a notify target to its device of Home Assistant (ADR-086).
const (
	// EvidenceEntity: a notify entity that the entity registry assigns to the device.
	EvidenceEntity = "ENTITY_DEVICE"
	// EvidenceEntry: a legacy service that the integration names after the title of a
	// configuration entry having this device only.
	EvidenceEntry = "CONFIG_ENTRY"
)

// ErrTargetMismatch: before sending, Home Assistant no longer ties the target to the device.
const ErrTargetMismatch = "NOTIFY_TARGET_MISMATCH"

type binding struct{ target, evidence string }

// targets returns, by device id of Home Assistant, the notify target that Home Assistant itself
// ties to the device, never one guessed from a name or chosen because it is the only one
// (ADR-084, ADR-085, ADR-086):
//   - the notify entity registered on the device, when it has exactly one;
//   - otherwise the legacy service that the integration names after the title of the
//     configuration entry of the device (Companion app "mobile_app_<title>", LG webOS
//     "<title>"), when that entry has this device only and the service exists.
//
// A target claimed by two devices is given to neither.
func targets(ev map[string]*evidence, services map[string]bool) map[string]binding {
	entryDevices := map[string]int{}
	for _, e := range ev {
		seen := map[string]bool{}
		for _, en := range e.entries {
			if !seen[en.id] {
				seen[en.id] = true
				entryDevices[en.id]++
			}
		}
	}
	candidates := map[string]binding{}
	claims := map[string]int{}
	for id, e := range ev {
		if b := notifyCandidate(e, services, entryDevices); b.target != "" {
			candidates[id] = b
			claims[b.target]++
		}
	}
	out := map[string]binding{}
	for id, b := range candidates {
		if claims[b.target] == 1 {
			out[id] = b
		}
	}
	return out
}

// bindNotify gives each device its id, its addresses and its notify target with the evidence.
func bindNotify(devices []Device, raw []rawDevice, services map[string]bool, ev map[string]*evidence) {
	bound := targets(ev, services)
	for i, r := range raw {
		if !deviceIDPattern.MatchString(r.ID) {
			continue
		}
		devices[i].HAID = r.ID
		if e := ev[r.ID]; e != nil {
			devices[i].IPs = e.ips
		}
		if b, ok := bound[r.ID]; ok {
			devices[i].NotifyService = b.target
			devices[i].NotifyEvidence = b.evidence
		}
	}
}

func notifyCandidate(e *evidence, services map[string]bool, entryDevices map[string]int) binding {
	if len(e.entities) == 1 {
		return binding{e.entities[0], EvidenceEntity}
	}
	if len(e.entities) > 1 {
		return binding{} // several notify entities: which one shows on the screen is not known
	}
	for _, en := range e.entries {
		prefix, ok := legacyByEntry[en.domain]
		if ok && en.slug != "" && servicePattern.MatchString(prefix+en.slug) && services[prefix+en.slug] &&
			entryDevices[en.id] == 1 {
			return binding{prefix + en.slug, EvidenceEntry}
		}
	}
	return binding{}
}

// Notify asks Home Assistant to show the message through one notify service. Before calling it,
// the address of Home Assistant must be in scope, the service must still exist and Home Assistant
// must still tie it to the device haDeviceID of the link. Only the
// notify domain can be called: the service name cannot contain a path or another domain.
func Notify(ctx context.Context, cfg Config, inScope func(netip.Addr) bool, haDeviceID, service, title, message string) string {
	entity := entityPattern.MatchString(service)
	if (!servicePattern.MatchString(service) && !entity) || !validText(message, maxMessage, true) || message == "" ||
		!validText(title, maxTitle, false) {
		return ErrInvalidMessage
	}
	target, https, err := cfg.endpoint()
	if err != nil {
		return ErrNotConfigured
	}
	if !inScope(target.Addr()) {
		return WarnOutOfScope
	}
	c := newClient(cfg, target, https)
	body := map[string]string{"message": message}
	if title != "" {
		body["title"] = title
	}
	path := "/api/services/notify/" + service
	services, w := c.notifyServices(ctx)
	if w != "" {
		return w
	}
	if entity {
		// notify entity: it must still exist; the service notify.send_message targets only it
		var state json.RawMessage
		switch w := c.call(ctx, http.MethodGet, "/api/states/"+service, nil, &state); w {
		case "":
		case WarnInvalidResponse:
			return ErrServiceMissing
		default:
			return w
		}
		body["entity_id"] = service
		path = "/api/services/notify/send_message"
	} else if !services[service] {
		return ErrServiceMissing
	}
	// the same evidence as the inventory, read again now: the target must still be the one that
	// Home Assistant ties to the device of the link, and to no other device (ADR-086)
	if !deviceIDPattern.MatchString(haDeviceID) || targets(c.readEvidence(ctx), services)[haDeviceID].target != service {
		return ErrTargetMismatch
	}
	data, _ := json.Marshal(body)
	var out json.RawMessage
	switch w := c.call(ctx, http.MethodPost, path, data, &out); w {
	case "":
		return ""
	case WarnInvalidResponse:
		return ErrRejected
	default:
		return w
	}
}

func validText(s string, limit int, newlines bool) bool {
	if utf8.RuneCountInString(s) > limit || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && !(newlines && r == '\n') {
			return false
		}
	}
	return true
}
