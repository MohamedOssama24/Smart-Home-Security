package com.shsc.control;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.shsc.support.ApiClient.Response;
import com.shsc.support.Fixtures;
import com.shsc.support.IntegrationTest;
import com.shsc.support.TestAccounts.Account;
import com.shsc.support.TestAgents;
import com.shsc.support.TestAgents.EnrolledAgent;

import tools.jackson.databind.JsonNode;

/**
 * Links to Home Assistant kept across scans (ADR-086). [MOCK] data on 192.168.69.0/24: a phone of
 * the Companion app that reports its Wi-Fi address, a device that later takes the same address
 * (DHCP), a tablet linked by name; probable → verified, reassignment, change of address, check of
 * the link before a queued message leaves, revoke, confirm, correct, isolation of the tenants.
 */
class DeviceLinksTest extends IntegrationTest {

    private static final String PHONE = "00:11:22:00:69:40";
    private static final String OTHER = "00:11:22:00:69:41";
    private static final String TABLET = "00:11:22:00:69:42";
    private static final String HA_PHONE = "mock-ha-phone";
    private static final String HA_TABLET = "mock-ha-tablet";

    private TestAgents agents() {
        return new TestAgents(this::client, json);
    }

    private static Map<String, Object> arp(String ip, String mac) {
        return Map.of("ip", ip, "mac", mac, "method", "ARP", "observedAt", Instant.now().toString());
    }

    private static Map<String, Object> phone(String ip) {
        return Map.of("name", "[MOCK] Pixel", "protocol", "IP", "macs", List.of(), "entities", 4, "domains",
                List.of("sensor"), "ips", List.of(ip), "haDeviceId", HA_PHONE, "notifyService",
                "mobile_app_mock_pixel", "notifyEvidence", "CONFIG_ENTRY");
    }

    private static Map<String, Object> tablet() {
        return Map.of("name", "[MOCK] Tablet cucina", "protocol", "IP", "macs", List.of(), "entities", 2,
                "domains", List.of("notify"), "haDeviceId", HA_TABLET, "notifyService", "notify.mock_tablet_cucina",
                "notifyEvidence", "ENTITY_DEVICE");
    }

    private void scan(Account owner, String home, EnrolledAgent agent, List<Map<String, Object>> observations,
            List<Map<String, Object>> ha) {
        Response created = owner.api().post("/api/v1/homes/" + home + "/scans", Map.of("profile", "DISCOVERY"));
        assertThat(created.status()).as(created.body()).isEqualTo(202);
        String base = "/api/v1/agent/scans/" + created.text("id");
        assertThat(agents().as(agent).post(base + "/ack", null).status()).isEqualTo(200);
        assertThat(agents().as(agent).post(base + "/results", Map.of("schemaVersion", 1, "batchSeq", 0,
                "observations", observations)).status()).isEqualTo(200);
        Response r = agents().as(agent).post(base + "/results", Map.of("schemaVersion", 1, "batchSeq", 1,
                "observations", List.of(), "homeAssistant", Map.of("ip", "192.168.69.5", "version", "2026.11.1",
                        "https", false, "observedAt", Instant.now().toString(), "devices", ha)));
        assertThat(r.status()).as(r.body()).isEqualTo(200);
        assertThat(agents().as(agent).post(base + "/complete", Map.of("schemaVersion", 1, "totalBatches", 2,
                "outcome", "COMPLETED", "warnings", List.of())).status()).isEqualTo(200);
    }

    private JsonNode link(Account owner, String home, String deviceId, String haId) {
        for (JsonNode l : owner.api().get("/api/v1/homes/" + home + "/device-links").json().get("links")) {
            if (l.get("deviceId").asString().equals(deviceId) && l.get("haDeviceId").asString().equals(haId)) {
                return l;
            }
        }
        return null;
    }

    private Map<String, String> devices(Account owner, String home) {
        Map<String, String> ids = new HashMap<>();
        for (JsonNode d : owner.api().get("/api/v1/homes/" + home + "/devices").json()) {
            ids.put(d.get("mac").asString(), d.get("id").asString());
        }
        return ids;
    }

    private JsonNode caps(Account owner, String deviceId) {
        return owner.api().get("/api/v1/devices/" + deviceId + "/capabilities").json();
    }

    private List<String> actions(Account owner, JsonNode link) {
        List<String> out = new ArrayList<>();
        for (JsonNode e : owner.api().get("/api/v1/device-links/" + link.get("id").asString() + "/events").json()) {
            out.add(e.get("action").asString() + ":" + e.get("newStatus").asString() + ":"
                    + e.path("reason").asString("") + ":" + (e.path("actorUserId").isNull()
                            || e.path("actorUserId").isMissingNode() ? "system" : "user"));
        }
        return out;
    }

    @Test
    void linksFollowTheEvidenceAndTheUserWithAudit() throws Exception {
        Account owner = accounts().individual();
        String home = Fixtures.createHome(owner, "Casa collegamenti");
        String network = Fixtures.createNetwork(owner, home, "192.168.69.0/24");
        assertThat(owner.api().post("/api/v1/networks/" + network + "/authorization",
                Map.of("attestation", true, "attestationVersion", "1")).status()).isEqualTo(200);
        EnrolledAgent agent = agents().enroll(owner, home);
        Map<String, Object> caps = new HashMap<>(Map.of("privileged", false, "arp", "os_api", "icmp", "os_api",
                "warnings", List.of(), "routerIntegrations", List.of(), "deviceControl", List.of("HA_NOTIFY")));
        assertThat(agents().as(agent).post("/api/v1/agent/heartbeat", Map.of("schemaVersion", 1, "agentVersion",
                "0.10.1", "uptimeSeconds", 5, "interfacesHash", "f".repeat(64), "queueDepth", 0, "capabilities",
                caps)).status()).isEqualTo(200);

        // scan 1: Home Assistant reports the address the scan saw on the phone → PROBABLE
        scan(owner, home, agent, List.of(arp("192.168.69.40", PHONE), arp("192.168.69.42", TABLET)),
                List.of(phone("192.168.69.40"), tablet()));
        Map<String, String> ids = devices(owner, home);
        JsonNode l = link(owner, home, ids.get(PHONE), HA_PHONE);
        assertThat(l.get("status").asString()).isEqualTo("PROBABLE");
        assertThat(l.get("kind").asString()).isEqualTo("IP");
        assertThat(l.get("source").asString()).isEqualTo("AUTOMATIC");
        assertThat(l.get("evidence").asString()).isEqualTo("192.168.69.40");
        String scan1 = l.get("originScanId").asString();
        assertThat(l.get("createdAt").isNull()).isFalse();
        assertThat(caps(owner, ids.get(PHONE)).at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
        assertThat(owner.api().post("/api/v1/devices/" + ids.get(PHONE) + "/messages",
                Map.of("message", "Ciao", "confirm", true)).status()).isEqualTo(409);

        // the tablet gets a name equal to the one in Home Assistant: linked by name, UNVERIFIED
        assertThat(owner.api().put("/api/v1/devices/" + ids.get(TABLET) + "/name",
                Map.of("name", "[MOCK] Tablet cucina")).status()).isEqualTo(200);

        // scans 2 and 3: same pair, same address → still PROBABLE (an address alone is never verified)
        for (int i = 0; i < 2; i++) {
            scan(owner, home, agent, List.of(arp("192.168.69.40", PHONE), arp("192.168.69.42", TABLET)),
                    List.of(phone("192.168.69.40"), tablet()));
            l = link(owner, home, ids.get(PHONE), HA_PHONE);
            assertThat(l.get("status").asString()).isEqualTo("PROBABLE");
            assertThat(l.get("originScanId").asString()).isEqualTo(scan1);
            assertThat(l.get("verifiedAt").isNull()).isTrue();
            assertThat(caps(owner, ids.get(PHONE)).at("/message/reason").asString()).isEqualTo("LINK_PROBABLE");
            assertThat(owner.api().post("/api/v1/devices/" + ids.get(PHONE) + "/messages",
                    Map.of("message", "Ciao", "confirm", true)).status()).isEqualTo(409);
        }
        JsonNode byName = link(owner, home, ids.get(TABLET), HA_TABLET);
        assertThat(byName.get("status").asString()).isEqualTo("UNVERIFIED");
        assertThat(caps(owner, ids.get(TABLET)).at("/message/reason").asString()).isEqualTo("LINK_NOT_VERIFIED");

        // scan 4: the phone is offline, Home Assistant still reports its last address → unchanged, PROBABLE
        scan(owner, home, agent, List.of(arp("192.168.69.42", TABLET)), List.of(phone("192.168.69.40"), tablet()));
        l = link(owner, home, ids.get(PHONE), HA_PHONE);
        assertThat(l.get("status").asString()).isEqualTo("PROBABLE");
        assertThat(l.get("evidence").asString()).isEqualTo("192.168.69.40");
        assertThat(l.get("verifiedAt").isNull()).isTrue();

        // scan 5: DHCP gives the phone's address to another device → SUSPENDED (REASSIGNED)
        scan(owner, home, agent, List.of(arp("192.168.69.41", PHONE), arp("192.168.69.40", OTHER),
                arp("192.168.69.42", TABLET)), List.of(phone("192.168.69.40"), tablet()));
        ids = devices(owner, home);
        l = link(owner, home, ids.get(PHONE), HA_PHONE);
        assertThat(l.get("status").asString()).isEqualTo("SUSPENDED");
        assertThat(l.get("reason").asString()).isEqualTo("REASSIGNED");
        JsonNode taken = link(owner, home, ids.get(OTHER), HA_PHONE);
        assertThat(taken.get("status").asString()).isEqualTo("PROBABLE"); // never verified
        for (String device : List.of(PHONE, OTHER)) {
            assertThat(caps(owner, ids.get(device)).at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
        }

        // scan 6: the phone keeps .41 and Home Assistant now reports .41 → restored as PROBABLE only
        scan(owner, home, agent, List.of(arp("192.168.69.41", PHONE), arp("192.168.69.42", TABLET)),
                List.of(phone("192.168.69.41"), tablet()));
        l = link(owner, home, ids.get(PHONE), HA_PHONE);
        assertThat(l.get("status").asString()).isEqualTo("PROBABLE");
        assertThat(l.get("evidence").asString()).isEqualTo("192.168.69.41");
        assertThat(link(owner, home, ids.get(OTHER), HA_PHONE).get("status").asString()).isEqualTo("SUSPENDED");
        assertThat(actions(owner, l)).containsExactly("CREATED:PROBABLE::system",
                "SUSPENDED:SUSPENDED:REASSIGNED:system", "RESTORED:PROBABLE::system");

        // the user confirms the phone: VERIFIED by the user, messages allowed
        Response confirmedPhone = owner.api().post("/api/v1/device-links/" + l.get("id").asString() + "/confirm",
                Map.of("confirm", true));
        assertThat(confirmedPhone.status()).as(confirmedPhone.body()).isEqualTo(200);
        assertThat(confirmedPhone.text("status")).isEqualTo("VERIFIED");
        assertThat(caps(owner, ids.get(PHONE)).at("/message/status").asString()).isEqualTo("SUPPORTED");

        // a message is queued; before it leaves, a scan ties the phone's device of Home Assistant elsewhere
        Response queued = owner.api().post("/api/v1/devices/" + ids.get(PHONE) + "/messages",
                Map.of("message", "Cena pronta", "confirm", true));
        assertThat(queued.status()).as(queued.body()).isEqualTo(202);
        scan(owner, home, agent, List.of(arp("192.168.69.43", PHONE), arp("192.168.69.41", OTHER),
                arp("192.168.69.42", TABLET)), List.of(phone("192.168.69.41"), tablet()));
        l = link(owner, home, ids.get(PHONE), HA_PHONE);
        assertThat(l.get("status").asString()).isEqualTo("SUSPENDED");
        assertThat(l.get("reason").asString()).isEqualTo("CONTRADICTED");
        assertThat(link(owner, home, ids.get(OTHER), HA_PHONE).get("status").asString()).isEqualTo("PROBABLE");
        // the queued message is not delivered to anyone: checked again just before leaving
        assertThat(agents().as(agent).get("/api/v1/agent/jobs/next?wait=0").status()).isEqualTo(204);
        JsonNode history = owner.api().get("/api/v1/homes/" + home + "/messages").json();
        assertThat(history.get(0).get("status").asString()).isEqualTo("FAILED");
        assertThat(history.get(0).get("errorCode").asString()).isEqualTo("LINK_CHANGED");
        for (String device : List.of(PHONE, OTHER)) {
            assertThat(caps(owner, ids.get(device)).at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
        }

        // the user revokes it: never restored automatically, even with the same evidence
        String phoneLink = l.get("id").asString();
        assertThat(owner.api().post("/api/v1/device-links/" + phoneLink + "/revoke", Map.of("confirm", false))
                .status()).isEqualTo(400);
        assertThat(owner.api().post("/api/v1/device-links/" + phoneLink + "/revoke", Map.of("confirm", true))
                .status()).isEqualTo(200);
        scan(owner, home, agent, List.of(arp("192.168.69.43", PHONE), arp("192.168.69.42", TABLET)),
                List.of(phone("192.168.69.43"), tablet()));
        assertThat(link(owner, home, ids.get(PHONE), HA_PHONE).get("status").asString()).isEqualTo("REVOKED");
        assertThat(caps(owner, ids.get(PHONE)).at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");

        // the user corrects it (links the phone to its device of Home Assistant): VERIFIED by the user
        assertThat(owner.api().put("/api/v1/devices/" + ids.get(PHONE) + "/home-assistant-link",
                Map.of("haDeviceId", "mock-unknown", "confirm", true)).status()).isEqualTo(400);
        Response corrected = owner.api().put("/api/v1/devices/" + ids.get(PHONE) + "/home-assistant-link",
                Map.of("haDeviceId", HA_PHONE, "confirm", true));
        assertThat(corrected.status()).as(corrected.body()).isEqualTo(200);
        assertThat(corrected.text("status")).isEqualTo("VERIFIED");
        assertThat(corrected.text("source")).isEqualTo("USER");
        assertThat(caps(owner, ids.get(PHONE)).at("/message/status").asString()).isEqualTo("SUPPORTED");

        // the user confirms the link by name of the tablet
        Response confirmed = owner.api().post("/api/v1/device-links/" + byName.get("id").asString() + "/confirm",
                Map.of("confirm", true));
        assertThat(confirmed.status()).as(confirmed.body()).isEqualTo(200);
        assertThat(caps(owner, ids.get(TABLET)).at("/message/target").asString())
                .isEqualTo("notify.mock_tablet_cucina");
        assertThat(actions(owner, link(owner, home, ids.get(TABLET), HA_TABLET)))
                .containsExactly("CREATED:UNVERIFIED::system", "CONFIRMED:VERIFIED::user");
        assertThat(actions(owner, link(owner, home, ids.get(PHONE), HA_PHONE))).endsWith(
                "CONFIRMED:VERIFIED::user", "SUSPENDED:SUSPENDED:CONTRADICTED:system",
                "REVOKED:REVOKED:REVOKED_BY_USER:user", "CORRECTED:VERIFIED::user");

        // the message now leaves with the device of Home Assistant of the link, for the agent to check
        Response sent = owner.api().post("/api/v1/devices/" + ids.get(PHONE) + "/messages",
                Map.of("message", "Cena pronta", "confirm", true));
        assertThat(sent.status()).as(sent.body()).isEqualTo(202);
        Response job = agents().as(agent).get("/api/v1/agent/jobs/next?wait=0");
        assertThat(job.status()).as(job.body()).isEqualTo(200);
        JsonNode payload = json.readTree(new String(Base64.getUrlDecoder().decode(job.text("payload")),
                StandardCharsets.UTF_8));
        assertThat(payload.get("haDeviceId").asString()).isEqualTo(HA_PHONE);
        assertThat(payload.get("target").asString()).isEqualTo("mobile_app_mock_pixel");

        // other tenants neither see nor change the links
        Account other = accounts().individual();
        assertThat(other.api().get("/api/v1/homes/" + home + "/device-links").status()).isEqualTo(404);
        assertThat(other.api().get("/api/v1/device-links/" + phoneLink + "/events").status()).isEqualTo(404);
        assertThat(other.api().post("/api/v1/device-links/" + phoneLink + "/revoke", Map.of("confirm", true))
                .status()).isEqualTo(404);
        assertThat(other.api().post("/api/v1/device-links/" + phoneLink + "/confirm", Map.of("confirm", true))
                .status()).isEqualTo(404);
        assertThat(other.api().put("/api/v1/devices/" + ids.get(PHONE) + "/home-assistant-link",
                Map.of("haDeviceId", HA_PHONE, "confirm", true)).status()).isEqualTo(404);
        assertThat(link(owner, home, ids.get(PHONE), HA_PHONE).get("status").asString()).isEqualTo("VERIFIED");
    }
}
