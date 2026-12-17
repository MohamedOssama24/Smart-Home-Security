package com.shsc.control;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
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
 * Capabilities of the devices and messages shown on them (M25 part 1, ADR-084). [MOCK] data:
 * 192.168.69.0/24 authorized, an invented Home Assistant inventory with two tablets of the
 * Companion app (bound by MAC, one through a notify entity), a phone without MAC in Home Assistant
 * that reports its Wi-Fi address (linked by IP: probable after one scan, verified by the second,
 * ADR-085/086), a second phone without MAC and address (linked by name only: not verified), a lamp
 * (commands only; a notify service that Home Assistant does not tie to it is never used), a device
 * of Home Assistant whose MACs match two devices (ambiguous) and a printer unknown to Home Assistant.
 */
class DeviceMessagesTest extends IntegrationTest {

    private static final String TV = "00:11:22:00:69:31";
    private static final String PHONE = "00:11:22:00:69:32";
    private static final String LAMP = "00:11:22:00:69:33";
    private static final String PRINTER = "00:11:22:00:69:34";
    private static final String TABLET = "00:11:22:00:69:35";
    private static final String TWIN_A = "00:11:22:00:69:36";
    private static final String TWIN_B = "00:11:22:00:69:37";
    private static final String TV_SERVICE = "mobile_app_mock_tablet_soggiorno";
    private static final String TABLET_SERVICE = "notify.mock_tablet_cucina";
    private static final String PHONE2 = "00:11:22:00:69:38";

    private TestAgents agents() {
        return new TestAgents(this::client, json);
    }

    private Response heartbeat(EnrolledAgent agent, List<String> deviceControl) {
        Map<String, Object> caps = new HashMap<>(Map.of("privileged", false, "arp", "os_api", "icmp", "os_api",
                "warnings", List.of(), "routerIntegrations", List.of()));
        if (deviceControl != null) {
            caps.put("deviceControl", deviceControl);
        }
        return agents().as(agent).post("/api/v1/agent/heartbeat", Map.of("schemaVersion", 1, "agentVersion",
                "0.10.0", "uptimeSeconds", 5, "interfacesHash", "f".repeat(64), "queueDepth", 0, "capabilities", caps));
    }

    private static Map<String, Object> arp(String ip, String mac) {
        return Map.of("ip", ip, "mac", mac, "method", "ARP", "observedAt", Instant.now().toString());
    }

    private static Map<String, Object> haDevice(String name, List<String> macs, List<String> domains, String notify) {
        return haDevice(name, macs, domains, notify, List.of());
    }

    private static Map<String, Object> haDevice(String name, List<String> macs, List<String> domains, String notify,
            List<String> ips) {
        Map<String, Object> d = new HashMap<>(Map.of("name", name, "protocol", "IP", "macs", macs, "entities", 3,
                "domains", domains, "ips", ips, "haDeviceId", haId(name)));
        if (notify != null) {
            d.put("notifyService", notify);
            d.put("notifyEvidence", notify.startsWith("notify.") ? "ENTITY_DEVICE" : "CONFIG_ENTRY");
        }
        return d;
    }

    static String haId(String name) {
        return "mock-" + name.replaceAll("[^A-Za-z0-9]", "").toLowerCase(java.util.Locale.ROOT);
    }

    /** One completed scan with the observations and the inventory of Home Assistant. */
    private void scan(Account owner, String home, EnrolledAgent agent, List<Map<String, Object>> observations,
            List<Map<String, Object>> haDevices) {
        Response created = owner.api().post("/api/v1/homes/" + home + "/scans", Map.of("profile", "DISCOVERY"));
        assertThat(created.status()).as(created.body()).isEqualTo(202);
        String base = "/api/v1/agent/scans/" + created.text("id");
        assertThat(agents().as(agent).post(base + "/ack", null).status()).isEqualTo(200);
        assertThat(agents().as(agent).post(base + "/results", Map.of("schemaVersion", 1, "batchSeq", 0,
                "observations", observations)).status()).isEqualTo(200);
        Response ha = agents().as(agent).post(base + "/results", Map.of("schemaVersion", 1, "batchSeq", 1,
                "observations", List.of(), "homeAssistant", Map.of("ip", "192.168.69.5", "version", "2026.11.1",
                        "https", false, "observedAt", Instant.now().toString(), "devices", haDevices)));
        assertThat(ha.status()).as(ha.body()).isEqualTo(200);
        assertThat(agents().as(agent).post(base + "/complete", Map.of("schemaVersion", 1, "totalBatches", 2,
                "outcome", "COMPLETED", "warnings", List.of())).status()).isEqualTo(200);
    }

    private static JsonNode of(JsonNode list, String deviceId) {
        for (JsonNode c : list) {
            if (c.get("deviceId").asString().equals(deviceId)) {
                return c;
            }
        }
        throw new AssertionError(deviceId + " not in " + list);
    }

    @Test
    void messagesOnlyWhereSupportedConfirmedAndDeliveredBySignedJobs() throws Exception {
        Account owner = accounts().individual();
        String home = Fixtures.createHome(owner, "Casa messaggi");
        String network = Fixtures.createNetwork(owner, home, "192.168.69.0/24");
        assertThat(owner.api().post("/api/v1/networks/" + network + "/authorization",
                Map.of("attestation", true, "attestationVersion", "1")).status()).isEqualTo(200);
        EnrolledAgent agent = agents().enroll(owner, home);
        assertThat(heartbeat(agent, null).status()).isEqualTo(200); // agent before M25: read-only

        List<Map<String, Object>> observations = List.of(arp("192.168.69.31", TV), arp("192.168.69.32", PHONE),
                arp("192.168.69.33", LAMP), arp("192.168.69.34", PRINTER), arp("192.168.69.35", TABLET),
                arp("192.168.69.36", TWIN_A), arp("192.168.69.37", TWIN_B), arp("192.168.69.38", PHONE2));
        Map<String, Object> lampada = haDevice("[MOCK] Lampada", List.of(LAMP), List.of("light", "sensor"), null);
        lampada.put("notifyService", "mock_lampada"); // no evidence that Home Assistant ties it to the lamp
        List<Map<String, Object>> inventory = List.of(
                haDevice("[MOCK] Tablet soggiorno", List.of(TV), List.of("media_player", "remote"), TV_SERVICE),
                haDevice("[MOCK] Tablet cucina", List.of(TABLET), List.of("sensor"), TABLET_SERVICE),
                haDevice("[MOCK] Doppio", List.of(TWIN_A, TWIN_B), List.of("switch"), "mobile_app_mock_doppio"),
                haDevice("Pixel 7", List.of(), List.of("device_tracker", "sensor"), "mobile_app_pixel_7",
                        List.of("192.168.69.32")),
                haDevice("Pixel 8", List.of(), List.of("sensor"), "mobile_app_pixel_8"), lampada);
        scan(owner, home, agent, observations, inventory);

        Map<String, String> ids = new HashMap<>();
        for (JsonNode d : owner.api().get("/api/v1/homes/" + home + "/devices").json()) {
            ids.put(d.get("mac").asString(), d.get("id").asString());
        }
        // after one scan the address alone is only probable: no message
        JsonNode probable = of(owner.api().get("/api/v1/homes/" + home + "/device-capabilities").json(),
                ids.get(PHONE));
        assertThat(probable.at("/link/status").asString()).isEqualTo("PROBABLE");
        assertThat(probable.at("/link/evidence").asString()).isEqualTo("192.168.69.32");
        assertThat(probable.at("/message/reason").asString()).isEqualTo("LINK_PROBABLE");
        // the second phone has neither MAC nor address in Home Assistant: linked by its name only
        assertThat(owner.api().put("/api/v1/devices/" + ids.get(PHONE2) + "/name", Map.of("name", "Pixel-8"))
                .status()).isEqualTo(200);
        // a second scan finds the same address: still only probable (an address alone is never verified)
        scan(owner, home, agent, observations, inventory);
        probable = of(owner.api().get("/api/v1/homes/" + home + "/device-capabilities").json(), ids.get(PHONE));
        assertThat(probable.at("/link/status").asString()).isEqualTo("PROBABLE");
        assertThat(probable.at("/message/reason").asString()).isEqualTo("LINK_PROBABLE");
        // the owner confirms the link of the phone: VERIFIED by the user
        Response linkConfirmed = owner.api().post("/api/v1/device-links/" + probable.at("/link/id").asString()
                + "/confirm", Map.of("confirm", true));
        assertThat(linkConfirmed.status()).as(linkConfirmed.body()).isEqualTo(200);

        // read-only by default: the TV could show messages, but the agent does not allow it
        JsonNode caps = owner.api().get("/api/v1/homes/" + home + "/device-capabilities").json();
        JsonNode tv = of(caps, ids.get(TV));
        assertThat(tv.at("/message/status").asString()).isEqualTo("DISABLED");
        assertThat(tv.at("/message/reason").asString()).isEqualTo("MESSAGES_DISABLED_ON_AGENT");
        Response disabled = owner.api().post("/api/v1/devices/" + ids.get(TV) + "/messages",
                Map.of("message", "Cena pronta", "confirm", true));
        assertThat(disabled.status()).as(disabled.body()).isEqualTo(409);

        // the owner enables the messages on the agent
        assertThat(heartbeat(agent, List.of("HA_NOTIFY")).status()).isEqualTo(200);
        caps = owner.api().get("/api/v1/homes/" + home + "/device-capabilities").json();
        tv = of(caps, ids.get(TV));
        assertThat(tv.at("/read/status").asString()).isEqualTo("SUPPORTED");
        assertThat(tv.at("/read/channels/0").asString()).isEqualTo("HOME_ASSISTANT");
        assertThat(tv.at("/command/status").asString()).isEqualTo("SUPPORTED");
        assertThat(tv.at("/command/executable").asBoolean()).isFalse();
        assertThat(tv.at("/message/status").asString()).isEqualTo("SUPPORTED");
        assertThat(tv.at("/message/target").asString()).isEqualTo(TV_SERVICE);
        assertThat(tv.at("/message/link").asString()).isEqualTo("MAC");
        // linked by the address that Home Assistant reports, then confirmed by the owner
        JsonNode byIp = of(caps, ids.get(PHONE));
        assertThat(byIp.get("homeAssistantName").asString()).isEqualTo("Pixel 7");
        assertThat(byIp.at("/message/status").asString()).isEqualTo("SUPPORTED");
        assertThat(byIp.at("/message/link").asString()).isEqualTo("IP");
        assertThat(byIp.at("/link/status").asString()).isEqualTo("VERIFIED");
        assertThat(byIp.at("/link/source").asString()).isEqualTo("USER");
        assertThat(byIp.at("/message/target").asString()).isEqualTo("mobile_app_pixel_7");
        assertThat(of(caps, ids.get(TABLET)).at("/message/target").asString()).isEqualTo(TABLET_SERVICE);
        JsonNode phone = of(caps, ids.get(PHONE2));
        // a link by name cannot be verified: shown, but no message and no command declared
        assertThat(phone.get("homeAssistantName").asString()).isEqualTo("Pixel 8");
        assertThat(phone.at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
        assertThat(phone.at("/message/reason").asString()).isEqualTo("LINK_NOT_VERIFIED");
        assertThat(phone.at("/message/link").asString()).isEqualTo("NAME");
        assertThat(phone.at("/message/target").isMissingNode() || phone.at("/message/target").isNull()).isTrue();
        assertThat(phone.at("/command/status").asString()).isEqualTo("NOT_SUPPORTED");
        // one device of Home Assistant matching two devices: ambiguous, neither gets its service
        for (String twin : List.of(TWIN_A, TWIN_B)) {
            JsonNode t = of(caps, ids.get(twin));
            assertThat(t.at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
            assertThat(t.at("/message/reason").asString()).isEqualTo("AMBIGUOUS_LINK");
            assertThat(t.at("/command/status").asString()).isEqualTo("NOT_SUPPORTED");
        }
        for (String unverified : List.of(PHONE2, TWIN_A)) {
            Response refused = owner.api().post("/api/v1/devices/" + ids.get(unverified) + "/messages",
                    Map.of("message", "Ciao", "confirm", true));
            assertThat(refused.status()).isEqualTo(409);
            assertThat(refused.json().get("reason").asString()).isIn("LINK_NOT_VERIFIED", "AMBIGUOUS_LINK");
        }
        JsonNode lamp = of(caps, ids.get(LAMP));
        assertThat(lamp.at("/command/domains/0").asString()).isEqualTo("light");
        assertThat(lamp.at("/message/status").asString()).isEqualTo("NOT_SUPPORTED");
        assertThat(lamp.at("/message/reason").asString()).isEqualTo("NOTIFY_NOT_ATTRIBUTED");
        JsonNode printer = of(caps, ids.get(PRINTER));
        assertThat(printer.at("/read/status").asString()).isEqualTo("NOT_SUPPORTED");
        assertThat(printer.at("/message/reason").asString()).isEqualTo("NOT_IN_HOME_ASSISTANT");
        assertThat(printer.at("/message/alternatives/0").asString()).isEqualTo("OWNER_NOTIFICATION");

        // explicit confirmation, valid text, supported devices only
        assertThat(owner.api().post("/api/v1/devices/" + ids.get(TV) + "/messages",
                Map.of("message", "Cena pronta", "confirm", false)).status()).isEqualTo(400);
        assertThat(owner.api().post("/api/v1/devices/" + ids.get(TV) + "/messages",
                Map.of("message", "bad\u0007text", "confirm", true)).status()).isEqualTo(400);
        Response unsupported = owner.api().post("/api/v1/devices/" + ids.get(LAMP) + "/messages",
                Map.of("message", "Ciao", "confirm", true));
        assertThat(unsupported.status()).isEqualTo(409);
        assertThat(unsupported.json().get("code").asString()).isEqualTo("MESSAGE_NOT_SUPPORTED");

        Response sent = owner.api().post("/api/v1/devices/" + ids.get(TV) + "/messages",
                Map.of("title", "SHSC", "message", "Cena pronta", "confirm", true));
        assertThat(sent.status()).as(sent.body()).isEqualTo(202);
        assertThat(sent.text("status")).isEqualTo("QUEUED");
        String messageId = sent.text("id");

        // the agent receives it as a job signed like the scans, limited to the authorized networks
        Response job = agents().as(agent).get("/api/v1/agent/jobs/next?wait=0");
        assertThat(job.status()).as(job.body()).isEqualTo(200);
        JsonNode payload = json.readTree(new String(Base64.getUrlDecoder().decode(job.text("payload")),
                StandardCharsets.UTF_8));
        assertThat(payload.get("kind").asString()).isEqualTo("DEVICE_MESSAGE");
        assertThat(payload.get("messageId").asString()).isEqualTo(messageId);
        assertThat(payload.get("target").asString()).isEqualTo(TV_SERVICE);
        assertThat(payload.get("haDeviceId").asString()).isEqualTo(haId("[MOCK] Tablet soggiorno"));
        assertThat(payload.get("message").asString()).isEqualTo("Cena pronta");
        assertThat(payload.at("/targets/0/cidr").asString()).isEqualTo("192.168.69.0/24");
        assertThat(agents().as(agent).get("/api/v1/agent/jobs/next?wait=0").status()).isEqualTo(204);
        Response result = agents().as(agent).post("/api/v1/agent/messages/" + messageId + "/result",
                Map.of("status", "SENT"));
        assertThat(result.status()).as(result.body()).isEqualTo(200);
        assertThat(result.text("status")).isEqualTo("SENT");
        // the outcome is final: a different answer is refused, the same one is accepted again
        assertThat(agents().as(agent).post("/api/v1/agent/messages/" + messageId + "/result",
                Map.of("status", "FAILED", "errorCode", "HA_REJECTED")).status()).isEqualTo(409);
        assertThat(agents().as(agent).post("/api/v1/agent/messages/" + messageId + "/result",
                Map.of("status", "SENT")).status()).isEqualTo(200);
        assertThat(agents().as(agent).post("/api/v1/agent/messages/" + messageId + "/result",
                Map.of("status", "DONE")).status()).isEqualTo(400);

        // broadcast: preview with the recipients and the excluded devices, then confirmation
        Response preview = owner.api().post("/api/v1/homes/" + home + "/messages/preview",
                Map.of("title", "Avviso", "message", "Uscita alle 8"));
        assertThat(preview.status()).as(preview.body()).isEqualTo(200);
        assertThat(preview.json().get("recipients").size()).isEqualTo(3);
        assertThat(preview.json().get("excluded").size()).isEqualTo(5);
        String token = preview.text("previewToken");
        assertThat(owner.api().post("/api/v1/homes/" + home + "/messages/broadcast", Map.of("title", "Avviso",
                "message", "Uscita alle 9", "previewToken", token, "confirm", true)).status()).isEqualTo(409);
        assertThat(owner.api().post("/api/v1/homes/" + home + "/messages/broadcast", Map.of("title", "Avviso",
                "message", "Uscita alle 8", "previewToken", token, "confirm", false)).status()).isEqualTo(400);
        Response broadcast = owner.api().post("/api/v1/homes/" + home + "/messages/broadcast", Map.of("title",
                "Avviso", "message", "Uscita alle 8", "previewToken", token, "confirm", true));
        assertThat(broadcast.status()).as(broadcast.body()).isEqualTo(202);
        assertThat(broadcast.json().get("messages").size()).isEqualTo(3);
        String broadcastId = broadcast.text("broadcastId");

        // only the confirmed recipients are delivered, each to its own service; partial outcome
        Map<String, String> confirmed = Map.of(ids.get(TV), TV_SERVICE, ids.get(TABLET), TABLET_SERVICE,
                ids.get(PHONE), "mobile_app_pixel_7");
        Map<String, String> delivered = new HashMap<>();
        for (int i = 0; i < 3; i++) {
            Response next = agents().as(agent).get("/api/v1/agent/jobs/next?wait=0");
            assertThat(next.status()).as(next.body()).isEqualTo(200);
            JsonNode p = json.readTree(new String(Base64.getUrlDecoder().decode(next.text("payload")),
                    StandardCharsets.UTF_8));
            delivered.put(p.get("messageId").asString(), p.get("target").asString());
            assertThat(p.get("message").asString()).isEqualTo("Uscita alle 8");
        }
        assertThat(agents().as(agent).get("/api/v1/agent/jobs/next?wait=0").status()).isEqualTo(204);
        assertThat(delivered.values()).containsExactlyInAnyOrder(TV_SERVICE, TABLET_SERVICE, "mobile_app_pixel_7");
        for (JsonNode m : broadcast.json().get("messages")) {
            String target = delivered.get(m.get("id").asString());
            assertThat(target).isEqualTo(confirmed.get(m.get("deviceId").asString()));
            boolean ok = !target.equals(TABLET_SERVICE);
            assertThat(agents().as(agent).post("/api/v1/agent/messages/" + m.get("id").asString() + "/result",
                    ok ? Map.of("status", "SENT") : Map.of("status", "FAILED", "errorCode", "HA_REJECTED"))
                    .status()).isEqualTo(200);
        }

        JsonNode history = owner.api().get("/api/v1/homes/" + home + "/messages").json();
        assertThat(history.size()).isEqualTo(4);
        Map<String, String> outcome = new HashMap<>();
        for (JsonNode m : history) {
            if (broadcastId.equals(m.path("broadcastId").asString(""))) {
                outcome.put(m.get("deviceId").asString(), m.get("status").asString() + "/"
                        + m.path("errorCode").asString(""));
            } else {
                assertThat(m.get("status").asString()).isEqualTo("SENT");
            }
        }
        assertThat(outcome).containsExactlyInAnyOrderEntriesOf(
                Map.of(ids.get(TV), "SENT/", ids.get(TABLET), "FAILED/HA_REJECTED", ids.get(PHONE), "SENT/"));

        // an agent of another home cannot answer for these messages
        Account stranger = accounts().individual();
        EnrolledAgent foreign = agents().enroll(stranger, Fixtures.createHome(stranger, "Altra casa"));
        assertThat(agents().as(foreign).post("/api/v1/agent/messages/" + messageId + "/result",
                Map.of("status", "SENT")).status()).isEqualTo(404);

        // other tenants do not see the home
        Account other = accounts().individual();
        assertThat(other.api().get("/api/v1/homes/" + home + "/device-capabilities").status()).isEqualTo(404);
        assertThat(other.api().post("/api/v1/devices/" + ids.get(TV) + "/messages",
                Map.of("message", "x", "confirm", true)).status()).isEqualTo(404);
    }
}
