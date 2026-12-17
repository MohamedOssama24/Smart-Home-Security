package homeassistant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// notifyHA is a [MOCK] Home Assistant:
//   - a TV of the LG webOS integration, alone in its configuration entry "LG webOS TV" (legacy
//     service lg_webos_tv: bound through the entry);
//   - a phone of the Companion app, alone in its configuration entry "Pixel 7" (service
//     mobile_app_pixel_7: bound through the entry), that reports its Wi-Fi address (and a public
//     one, dropped);
//   - a display with one notify entity (bound to the entity);
//   - a speaker with two notify entities (which one shows is not known: not bound);
//   - a lamp, two Companion devices with the same name (ambiguous) and two TVs sharing one
//     configuration entry (not bound);
//   - a device named like the phone, outside the Companion app (never bound by name), and a
//     service mock_tv_soggiorno that no configuration entry or entity ties to a device.
type notifyHA struct {
	mu    sync.Mutex
	calls []string
	sent  map[string]string
}

const notifyDevices = `[
 {"id":"tv","n":"[MOCK] TV soggiorno","ids":[["webostv","x"]],"conn":[["mac","00:11:22:00:70:01"]],"e":2,
  "dom":["media_player","remote","Bad.Domain"],"sn":"mock_tv_soggiorno"},
 {"id":"phone","n":"Pixel 7","ids":[["mobile_app","y"]],"conn":[],"e":5,"dom":["device_tracker","sensor"],"sn":"pixel_7"},
 {"id":"display","n":"[MOCK] Display","ids":[["acme","d"]],"conn":[],"e":2,"dom":["notify","sensor"],"sn":"mock_display"},
 {"id":"speaker","n":"[MOCK] Speaker","ids":[["acme","s"]],"conn":[],"e":2,"dom":["notify"],"sn":"mock_speaker"},
 {"id":"lamp","n":"[MOCK] Lampada","ids":[["hue","z"]],"conn":[],"e":1,"dom":["light"],"sn":"mock_lampada"},
 {"id":"k1","n":"Cucina","ids":[["mobile_app","1"]],"conn":[],"e":1,"dom":[],"sn":"cucina"},
 {"id":"k2","n":"Cucina","ids":[["mobile_app","2"]],"conn":[],"e":1,"dom":[],"sn":"cucina"},
 {"id":"tva","n":"[MOCK] TV A","ids":[["webostv","a"]],"conn":[],"e":1,"dom":["media_player"],"sn":"mock_tv_a"},
 {"id":"tvb","n":"[MOCK] TV B","ids":[["webostv","b"]],"conn":[],"e":1,"dom":["media_player"],"sn":"mock_tv_b"},
 {"id":"fake","n":"pixel_7","ids":[["acme","f"]],"conn":[],"e":1,"dom":["sensor"],"sn":"pixel_7"}
]`

const notifyLinks = `[["tv",["192.168.69.31"],[]],["phone",["192.168.69.32","8.8.8.8"],[]],
 ["display",[],["notify.mock_display"]],["speaker",[],["notify.mock_speaker_a","notify.mock_speaker_b"]],
 ["bad id!",["192.168.69.99"],[]]]`

const notifyEntries = `[["tv","e1","webostv","lg_webos_tv"],["phone","e4","mobile_app","pixel_7"],
 ["k1","e5","mobile_app","cucina"],["k2","e6","mobile_app","cucina"],["tva","e2","webostv","lg_webos_tv_doppio"],
 ["tvb","e2","webostv","lg_webos_tv_doppio"],["lamp","e3","hue","hue_bridge"]]`

func (h *notifyHA) server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.calls = append(h.calls, r.Method+" "+r.URL.Path)
		h.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+mockToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/config":
			_, _ = w.Write([]byte(`{"version":"2026.11.1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/template":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch {
			case strings.Contains(body["template"], "config_entry_attr"):
				_, _ = w.Write([]byte(notifyEntries))
			case strings.Contains(body["template"], "dev.ip"):
				_, _ = w.Write([]byte(notifyLinks))
			default:
				_, _ = w.Write([]byte(notifyDevices))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/api/services":
			_, _ = w.Write([]byte(`[{"domain":"light","services":{"turn_on":{}}},
 {"domain":"notify","services":{"lg_webos_tv":{},"lg_webos_tv_doppio":{},"mock_tv_soggiorno":{},
  "mobile_app_pixel_7":{},"mobile_app_cucina":{},"pixel_7":{},"hue_bridge":{},"send_message":{}}}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/states/notify.mock_display":
			_, _ = w.Write([]byte(`{"entity_id":"notify.mock_display","state":"unknown"}`))
		case r.Method == http.MethodPost && (r.URL.Path == "/api/services/notify/lg_webos_tv" ||
			r.URL.Path == "/api/services/notify/send_message"):
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			h.mu.Lock()
			h.sent = body
			h.mu.Unlock()
			_, _ = w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestCollectBindsOnlyVerifiableNotifyTargets(t *testing.T) {
	h := &notifyHA{}
	srv := h.server(t)
	defer srv.Close()
	inv, warns := Collect(context.Background(), Config{URL: srv.URL, Token: mockToken}, all, fixedNow)
	if inv == nil {
		t.Fatalf("no inventory: %v", warns)
	}
	got := map[string]string{}
	ips := map[string][]string{}
	evidence := map[string]string{}
	for _, d := range inv.Devices {
		got[d.Name] = d.NotifyService
		ips[d.Name] = d.IPs
		evidence[d.Name] = d.NotifyEvidence
	}
	if evidence["[MOCK] TV soggiorno"] != EvidenceEntry || evidence["Pixel 7"] != EvidenceEntry ||
		evidence["[MOCK] Display"] != EvidenceEntity || evidence["[MOCK] Lampada"] != "" {
		t.Fatalf("evidence %v", evidence)
	}
	if inv.Devices[0].HAID != "tv" || inv.Devices[1].HAID != "phone" {
		t.Fatalf("ids %q %q", inv.Devices[0].HAID, inv.Devices[1].HAID)
	}
	want := map[string]string{"[MOCK] TV soggiorno": "lg_webos_tv", "Pixel 7": "mobile_app_pixel_7",
		"[MOCK] Display": "notify.mock_display", "[MOCK] Speaker": "", "[MOCK] Lampada": "", "Cucina": "",
		"[MOCK] TV A": "", "[MOCK] TV B": "", "pixel_7": ""}
	for name, service := range want {
		if got[name] != service {
			t.Fatalf("%s: notify %q, want %q (all %v)", name, got[name], service, got)
		}
	}
	if !slices.Equal(ips["Pixel 7"], []string{"192.168.69.32"}) || !slices.Equal(ips["[MOCK] TV soggiorno"],
		[]string{"192.168.69.31"}) || len(ips["[MOCK] Lampada"]) != 0 {
		t.Fatalf("addresses %v", ips)
	}
	if !slices.Equal(inv.Devices[0].Domains, []string{"media_player", "remote"}) {
		t.Fatalf("domains %v", inv.Devices[0].Domains)
	}
	for _, c := range h.calls {
		if c != "GET /api/config" && c != "POST /api/template" && c != "GET /api/services" {
			t.Fatalf("unexpected call while collecting: %s", c)
		}
	}
}

func TestCollectWithoutEvidenceTemplatesStillSendsTheInventory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		switch {
		case r.URL.Path == "/api/config":
			_, _ = w.Write([]byte(`{"version":"2023.1.0"}`))
		case r.URL.Path == "/api/template" && json.NewDecoder(r.Body).Decode(&body) == nil &&
			!strings.Contains(body["template"], "dev.ip") && !strings.Contains(body["template"], "config_entry_attr"):
			_, _ = w.Write([]byte(notifyDevices))
		case r.URL.Path == "/api/services":
			_, _ = w.Write([]byte(`[{"domain":"notify","services":{"mobile_app_pixel_7":{},"lg_webos_tv":{}}}]`))
		default:
			w.WriteHeader(http.StatusBadRequest) // an older Home Assistant: unknown template function
		}
	}))
	defer srv.Close()
	inv, _ := Collect(context.Background(), Config{URL: srv.URL, Token: mockToken}, all, fixedNow)
	if inv == nil || len(inv.Devices) != 10 {
		t.Fatalf("inventory %v", inv)
	}
	for _, d := range inv.Devices {
		// without the evidence of the configuration entries nothing is bound, not even by name
		if d.NotifyService != "" || d.NotifyEvidence != "" || len(d.IPs) != 0 {
			t.Fatalf("%s: %q %v", d.Name, d.NotifyService, d.IPs)
		}
	}
}

func TestNotifyCallsOnlyTheNamedNotifyService(t *testing.T) {
	h := &notifyHA{}
	srv := h.server(t)
	defer srv.Close()
	cfg := Config{URL: srv.URL, Token: mockToken}
	if code := Notify(context.Background(), cfg, all, "tv", "lg_webos_tv", "SHSC", "Cena pronta\nA tavola"); code != "" {
		t.Fatalf("code %q", code)
	}
	if h.sent["message"] != "Cena pronta\nA tavola" || h.sent["title"] != "SHSC" {
		t.Fatalf("sent %v", h.sent)
	}
	if last := h.calls[len(h.calls)-1]; last != "POST /api/services/notify/lg_webos_tv" {
		t.Fatalf("last call %s", last)
	}
}

func TestNotifyEntityTargetsOnlyThatEntity(t *testing.T) {
	h := &notifyHA{}
	srv := h.server(t)
	defer srv.Close()
	cfg := Config{URL: srv.URL, Token: mockToken}
	if code := Notify(context.Background(), cfg, all, "display", "notify.mock_display", "", "Cena pronta"); code != "" {
		t.Fatalf("code %q", code)
	}
	if h.sent["entity_id"] != "notify.mock_display" || h.sent["message"] != "Cena pronta" || len(h.sent) != 2 {
		t.Fatalf("sent %v", h.sent)
	}
	if got := Notify(context.Background(), cfg, all, "display", "notify.mock_gone", "", "x"); got != ErrServiceMissing {
		t.Fatalf("removed entity: %q", got)
	}
	for _, c := range h.calls[len(h.calls)-1:] {
		if c != "GET /api/states/notify.mock_gone" {
			t.Fatalf("a removed entity was called: %s", c)
		}
	}
}

func TestNotifyRefusals(t *testing.T) {
	h := &notifyHA{}
	srv := h.server(t)
	defer srv.Close()
	cfg := Config{URL: srv.URL, Token: mockToken}
	cases := []struct {
		name, service, title, message string
		want                          string
	}{
		{"path in the service", "../light/turn_on", "", "x", ErrInvalidMessage},
		{"other domain", "light.turn_on", "", "x", ErrInvalidMessage},
		{"path in the entity", "notify.x/../../light", "", "x", ErrInvalidMessage},
		{"control character", "lg_webos_tv", "", "a\u0007b", ErrInvalidMessage},
		{"empty message", "lg_webos_tv", "", "", ErrInvalidMessage},
		{"service removed", "mobile_app_old_phone", "", "x", ErrServiceMissing},
	}
	for _, c := range cases {
		if got := Notify(context.Background(), cfg, all, "tv", c.service, c.title, c.message); got != c.want {
			t.Fatalf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	before := len(h.calls)
	if got := Notify(context.Background(), cfg, none, "tv", "lg_webos_tv", "", "x"); got != WarnOutOfScope {
		t.Fatalf("out of scope: %q", got)
	}
	if len(h.calls) != before {
		t.Fatal("a request was sent to a Home Assistant outside the authorized networks")
	}
	if got := Notify(context.Background(), Config{URL: srv.URL, Token: "MOCK-wrong-token-0123456789"}, all,
		"tv", "lg_webos_tv", "", "x"); got != WarnAuthFailed {
		t.Fatalf("wrong token: %q", got)
	}
	for _, c := range h.calls {
		if c == "POST /api/services/notify/mobile_app_old_phone" {
			t.Fatal("a missing service was called")
		}
	}
}

// Just before sending, the target must still be the one that Home Assistant ties to the device
// of the link (ADR-086): another device's target, an ambiguous one, a service that nothing ties
// to a device or a missing device id are refused without calling any notify service.
func TestNotifyChecksTheTargetAgainstTheDeviceBeforeSending(t *testing.T) {
	h := &notifyHA{}
	srv := h.server(t)
	defer srv.Close()
	cfg := Config{URL: srv.URL, Token: mockToken}
	cases := []struct{ name, device, service string }{
		{"target of another device", "tv", "notify.mock_display"},
		{"phone with the target of the TV", "phone", "lg_webos_tv"},
		{"ambiguous Companion devices", "k1", "mobile_app_cucina"},
		{"service tied to no device", "tv", "mock_tv_soggiorno"},
		{"service named like a device", "fake", "pixel_7"},
		{"missing device id", "", "lg_webos_tv"},
		{"invalid device id", "tv/../x", "lg_webos_tv"},
	}
	for _, c := range cases {
		if got := Notify(context.Background(), cfg, all, c.device, c.service, "", "x"); got != ErrTargetMismatch {
			t.Fatalf("%s: %q", c.name, got)
		}
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "POST /api/services/") {
			t.Fatalf("a notify service was called: %s", c)
		}
	}
	if h.sent != nil {
		t.Fatalf("sent %v", h.sent)
	}
}
