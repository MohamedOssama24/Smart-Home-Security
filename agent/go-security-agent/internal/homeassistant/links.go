package homeassistant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
)

// Evidence that ties a device of Home Assistant to a device of the network and to a notify
// target without guessing (M25, ADR-085). Read with two optional templates: when one of them
// fails (an older Home Assistant without a template function), the inventory is still sent and
// only the evidence of that template is missing.
//
//   - linkTemplate: for each device, the private IPv4 addresses that its entities report as
//     state (the "Wi-Fi IP address" sensor of the Companion app) or as attribute ip, ip_address,
//     host (device trackers, media players…), and its notify entities (notify.<object>);
//   - entryTemplate: the configuration entries of each device (domain and slug of the title),
//     to find the legacy notify service that an integration names after its entry.
const linkTemplate = `{%- set ns = namespace(out=[]) -%}
{%- set ipv4 = '^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])$' -%}
{%- for d in states | map(attribute='entity_id') | map('device_id') | reject('none') | unique -%}
{%- set dev = namespace(ip=[], ne=[]) -%}
{%- for e in device_entities(d) -%}
{%- set s = states(e) -%}
{%- if s is string and s is match(ipv4) -%}{%- set dev.ip = dev.ip + [s] -%}{%- endif -%}
{%- for a in ['ip', 'ip_address', 'host'] -%}{%- set v = state_attr(e, a) -%}
{%- if v is string and v is match(ipv4) -%}{%- set dev.ip = dev.ip + [v] -%}{%- endif -%}
{%- endfor -%}
{%- if e.startswith('notify.') -%}{%- set dev.ne = dev.ne + [e] -%}{%- endif -%}
{%- endfor -%}
{%- set ns.out = ns.out + [[d, dev.ip | unique | list, dev.ne]] -%}
{%- endfor -%}
{{ ns.out | to_json }}`

const entryTemplate = `{%- set ns = namespace(out=[]) -%}
{%- for d in states | map(attribute='entity_id') | map('device_id') | reject('none') | unique -%}
{%- for c in device_attr(d, 'config_entries') or [] -%}
{%- set ns.out = ns.out + [[d, c, config_entry_attr(c, 'domain') or '', (config_entry_attr(c, 'title') or '') | slugify]] -%}
{%- endfor -%}
{%- endfor -%}
{{ ns.out | to_json }}`

const maxIPs = 8

var (
	deviceIDPattern = regexp.MustCompile(`^[0-9a-zA-Z_-]{1,64}$`)
	entityPattern   = regexp.MustCompile(`^notify\.[a-z0-9_]{1,100}$`)
)

// legacyByEntry are the integrations whose legacy notify service is named after the slug of the
// title of their configuration entry, with this prefix (bound only when the entry has one device).
var legacyByEntry = map[string]string{"webostv": "", "mobile_app": "mobile_app_"}

type evidence struct {
	ips      []string
	entities []string
	entries  []entry
}

type entry struct{ id, domain, slug string }

// readEvidence returns the evidence by device id; never an error: missing evidence binds nothing.
func (c *client) readEvidence(ctx context.Context) map[string]*evidence {
	out := map[string]*evidence{}
	get := func(id string) *evidence {
		if out[id] == nil {
			out[id] = &evidence{}
		}
		return out[id]
	}
	var links [][]json.RawMessage
	body, _ := json.Marshal(map[string]string{"template": linkTemplate})
	if c.call(ctx, http.MethodPost, "/api/template", body, &links) == "" {
		for _, l := range links {
			var id string
			var ips, entities []string
			if len(l) != 3 || json.Unmarshal(l[0], &id) != nil || !deviceIDPattern.MatchString(id) ||
				json.Unmarshal(l[1], &ips) != nil || json.Unmarshal(l[2], &entities) != nil {
				continue
			}
			e := get(id)
			e.ips = privateIPv4(ips)
			for _, n := range entities {
				if entityPattern.MatchString(n) && !contains(e.entities, n) {
					e.entities = append(e.entities, n)
				}
			}
		}
	}
	var entries [][]string
	body, _ = json.Marshal(map[string]string{"template": entryTemplate})
	if c.call(ctx, http.MethodPost, "/api/template", body, &entries) == "" {
		for _, r := range entries {
			if len(r) == 4 && deviceIDPattern.MatchString(r[0]) && r[1] != "" {
				get(r[0]).entries = append(get(r[0]).entries, entry{id: r[1], domain: r[2], slug: r[3]})
			}
		}
	}
	return out
}

// privateIPv4 keeps the private IPv4 addresses (a public address says nothing about the LAN and
// is not sent), sorted, at most maxIPs.
func privateIPv4(raw []string) []string {
	out := []string{}
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !a.IsPrivate() || contains(out, a.String()) {
			continue
		}
		out = append(out, a.String())
	}
	sort.Strings(out)
	if len(out) > maxIPs {
		out = out[:maxIPs]
	}
	return out
}
