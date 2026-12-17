package com.shsc.findings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.support.TransactionTemplate;

import com.shsc.identity.access.RoleAssignment.ScopeType;
import com.shsc.shared.persistence.TenantScope;
import com.shsc.support.ApiClient.Response;
import com.shsc.support.Fixtures;
import com.shsc.support.IntegrationTest;
import com.shsc.support.TestAccounts.Account;
import com.shsc.support.TestAgents;
import com.shsc.support.TestAgents.EnrolledAgent;
import com.shsc.vulnintel.VulnerabilityRepository;
import com.shsc.vulnintel.VulnerabilityRepository.CpeMatch;
import com.shsc.vulnintel.VulnerabilityRepository.Cve;
import com.shsc.vulnintel.VulnerabilityRepository.KevEntry;

import tools.jackson.databind.JsonNode;

/**
 * M21 end to end (ADR-089, docs/32-CVE.md): CVE of the device firmware (CPE and firmware confirmed
 * by the user, M20), confirmed classification, priority and remediation in the API, overview and
 * alerts, exclusion of the CVE with reason and note, permissions, audit, automatic reactivation
 * when the firmware version changes, user reinstatement, immutable history, tenant isolation, and
 * resolution once the firmware is fixed.
 * <p>CVE data: CVE-2023-1389 (TP-Link Archer AX21) as the production parser reads the real NVD
 * record (NvdReferenceCasesTest); the CVSS is the NVD one. Device and network are [MOCK].
 */
class CveExclusionIntegrationTest extends IntegrationTest {

    private static final String LAN = "192.168.72.0/24";
    private static final String IP = "192.168.72.30";
    private static final String MAC = "00:11:22:00:72:30";
    private static final String CVE = "CVE-2023-1389";
    private static final String MOCK_CVE = "CVE-2099-6001";
    private static final String DEVICE_CPE = "cpe:2.3:h:tp-link:archer_ax21:*:*:*:*:*:*:*:*";

    @Autowired
    private VulnerabilityRepository vulnerabilities;

    @Autowired
    private TransactionTemplate tx;

    @Autowired
    private JdbcClient jdbc;

    @Autowired
    private TenantScope tenantScope;

    @Autowired
    private Fixtures fixtures;

    private record Ready(Account owner, String home, EnrolledAgent agent) {
    }

    private TestAgents agents() {
        return new TestAgents(this::client, json);
    }

    private Ready ready() throws Exception {
        Account owner = accounts().individual();
        String home = Fixtures.createHome(owner, "Casa CVE");
        String network = Fixtures.createNetwork(owner, home, LAN);
        assertThat(owner.api().post("/api/v1/networks/" + network + "/authorization",
                Map.of("attestation", true, "attestationVersion", "1")).status()).isEqualTo(200);
        EnrolledAgent agent = agents().enroll(owner, home);
        Response heartbeat = agents().as(agent).post("/api/v1/agent/heartbeat", Map.of("schemaVersion", 1,
                "agentVersion", "0.10.0", "uptimeSeconds", 5, "interfacesHash", "e".repeat(64), "queueDepth", 0,
                "capabilities", Map.of("privileged", false, "arp", "os_api", "icmp", "os_api", "warnings", List.of())));
        assertThat(heartbeat.status()).as(heartbeat.body()).isEqualTo(200);
        return new Ready(owner, home, agent);
    }

    /** CVE-2023-1389 as FeedParsers stores it: firmware before 1.1.4, only on the Archer AX21 hardware. */
    private void feeds() {
        CpeMatch firmware = new CpeMatch("cpe:2.3:o:tp-link:archer_ax21_firmware:*:*:*:*:*:*:*:*", "o", "tp-link",
                "archer_ax21_firmware", "*", "*", null, null, null, "1.1.4", true, List.of("tp-link:archer_ax21"));
        Cve cve = new Cve(CVE, Instant.parse("2023-03-15T23:15:09Z"), Instant.parse("2026-06-17T05:27:50Z"),
                "TP-Link Archer AX21 (AX1800) firmware versions before 1.1.4 Build 20230219 contain a command "
                        + "injection vulnerability in the country form of the /cgi-bin/luci;stok=/locale endpoint.",
                "3.1", new BigDecimal("8.8"), "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "HIGH",
                List.of("CWE-77"), "[]", "Analyzed", List.of(firmware));
        Instant now = Instant.now();
        tx.executeWithoutResult(s -> {
            vulnerabilities.retainOnly(List.of());
            vulnerabilities.upsert(cve, now);
            // [MOCK] second CVE of the same firmware, fixed in 1.0.0: matched only without a known version
            vulnerabilities.upsert(new Cve(MOCK_CVE, Instant.parse("2099-01-01T00:00:00Z"),
                    Instant.parse("2099-01-02T00:00:00Z"), "MOCK vulnerability", "3.1", new BigDecimal("6.5"),
                    "CVSS:3.1/MOCK", "MEDIUM", List.of("CWE-79"), "[]", "Analyzed", List.of(new CpeMatch(
                            "cpe:2.3:o:tp-link:archer_ax21_firmware:*:*:*:*:*:*:*:*", "o", "tp-link",
                            "archer_ax21_firmware", "*", "*", null, null, null, "1.0.0", true,
                            List.of("tp-link:archer_ax21")))), now);
            vulnerabilities.replaceKev(List.of(new KevEntry(CVE, "TP-Link", "Archer AX-21", "command injection",
                    LocalDate.parse("2023-05-01"), LocalDate.parse("2023-05-22"), false)), now);
        });
    }

    private Response agentPost(Ready r, String scan, String op, Object body) {
        return agents().as(r.agent()).post("/api/v1/agent/scans/" + scan + "/" + op, body);
    }

    /** One complete QUICK scan seeing the [MOCK] router (no open port). */
    private void scan(Ready r) {
        Response created = r.owner().api().post("/api/v1/homes/" + r.home() + "/scans", Map.of("profile", "QUICK"));
        assertThat(created.status()).as(created.body()).isEqualTo(202);
        String scan = created.text("id");
        assertThat(agentPost(r, scan, "ack", null).status()).isEqualTo(200);
        Map<String, Object> summary = Map.of("profile", "QUICK", "listVersion", "2026.11-1",
                "tcp", Map.of("probed", 40, "open", 0, "closed", 40, "filtered", 0, "openFiltered", 0, "unknown", 0),
                "udp", Map.of("probed", 0, "open", 0, "closed", 0, "filtered", 0, "openFiltered", 0, "unknown", 0),
                "paused", false);
        List<Map<String, Object>> observations = List.of(
                Map.of("ip", IP, "mac", MAC, "method", "ARP", "observedAt", Instant.now().toString()),
                Map.of("ip", IP, "method", "PORTSCAN", "observedAt", Instant.now().toString(), "details", summary));
        Response hosts = agentPost(r, scan, "results", Map.of("schemaVersion", 1, "batchSeq", 0,
                "observations", observations, "ports", List.of()));
        assertThat(hosts.status()).as(hosts.body()).isEqualTo(200);
        Response done = agentPost(r, scan, "complete", Map.of("schemaVersion", 1, "totalBatches", 1,
                "outcome", "COMPLETED", "warnings", List.of()));
        assertThat(done.status()).as(done.body()).isEqualTo(200);
    }

    private static JsonNode cveFinding(JsonNode list) {
        for (JsonNode f : list) {
            if (CVE.equals(f.path("cveId").asString(null))) {
                return f;
            }
        }
        return null;
    }

    private JsonNode findings(Ready r) {
        Response list = r.owner().api().get("/api/v1/homes/" + r.home() + "/findings");
        assertThat(list.status()).as(list.body()).isEqualTo(200);
        return list.json();
    }

    private void confirm(Ready r, String device, String field, String value) {
        Response put = r.owner().api().put("/api/v1/devices/" + device + "/identity",
                Map.of("field", field, "value", value));
        assertThat(put.status()).as(put.body()).isEqualTo(200);
    }

    private int count(Account who, String sql) {
        AtomicReference<Integer> n = new AtomicReference<>();
        tenantScope.runAs(who.tenantId(), () -> n.set(tx.execute(s -> jdbc.sql(sql).query(Integer.class).single())));
        return n.get();
    }

    private JsonNode overview(Ready r) {
        for (JsonNode h : r.owner().api().get("/api/v1/overview").json()) {
            if (h.get("homeId").asString().equals(r.home())) {
                return h.get("security");
            }
        }
        throw new AssertionError("home not in the overview");
    }

    @Test
    void deviceCveIsConfirmedExcludedReactivatedAndResolved() throws Exception {
        feeds();
        Ready r = ready();
        scan(r);
        String device = r.owner().api().get("/api/v1/homes/" + r.home() + "/devices").json().get(0).get("id")
                .asString();
        // without maker/model/CPE nothing is matched: never a match on the vendor alone
        assertThat(cveFinding(findings(r))).isNull();

        // CPE and firmware confirmed by the user (M20): the CVE is confirmed on its own hardware
        confirm(r, device, "CPE", DEVICE_CPE);
        confirm(r, device, "FIRMWARE", "1.1.3");
        scan(r);
        JsonNode finding = cveFinding(findings(r));
        assertThat(finding).as(findings(r).toString()).isNotNull();
        assertThat(finding.get("ruleId").asString()).isEqualTo("cve.device-firmware");
        assertThat(finding.get("type").asString()).isEqualTo("CONFIRMED_VULNERABILITY");
        assertThat(finding.get("severity").asString()).isEqualTo("CRITICAL"); // HIGH raised: KEV
        String findingId = finding.get("id").asString();

        JsonNode vuln = r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerabilities").json().get(0);
        assertThat(vuln.get("cveId").asString()).isEqualTo(CVE);
        assertThat(vuln.get("verification").asString()).isEqualTo("CONFIRMED");
        assertThat(vuln.get("source").asString()).isEqualTo("DEVICE");
        assertThat(vuln.get("priority").get("level").asString()).isEqualTo("P1");
        JsonNode detail = r.owner().api().get("/api/v1/findings/" + findingId).json();
        assertThat(detail.toString()).contains("UPDATE_FIRMWARE", "1.1.4", "CWE-77");

        JsonNode security = overview(r);
        assertThat(security.get("openFindings").get("CRITICAL").asInt()).isEqualTo(1);
        assertThat(security.get("kevFindings").asInt()).isEqualTo(1);
        assertThat(security.get("toVerifyFindings").asInt()).isZero();
        assertThat(count(r.owner(), "SELECT count(*) FROM alerts WHERE type = 'NEW_FINDING'")).isEqualTo(1);

        // permissions, validation, isolation
        String base = "/api/v1/devices/" + device + "/vulnerabilities/" + CVE;
        Account reader = fixtures.addUser(accounts(), client(), r.owner(), "READ_ONLY", ScopeType.TENANT, null);
        Map<String, String> valid = Map.of("reason", "VENDOR_PATCHED", "note", "MOCK: backport del produttore");
        assertThat(reader.api().post(base + "/exclusion", valid).status()).isEqualTo(403);
        assertThat(reader.api().get(base + "/exclusions").status()).isEqualTo(200);
        Account stranger = accounts().individual();
        assertThat(stranger.api().post(base + "/exclusion", valid).status()).isEqualTo(404);
        assertThat(stranger.api().get(base + "/exclusions").status()).isEqualTo(404);
        assertThat(stranger.api().get("/api/v1/homes/" + r.home() + "/vulnerability-exclusions").status())
                .isEqualTo(404);
        assertThat(r.owner().api().post(base + "/exclusion", Map.of("reason", "VENDOR_PATCHED", "note", " "))
                .status()).isEqualTo(400);
        Response badReason = r.owner().api().post(base + "/exclusion", Map.of("reason", "BORED", "note", "x"));
        assertThat(badReason.text("code")).isEqualTo("INVALID_EXCLUSION_REASON");
        Response notMatched = r.owner().api().post("/api/v1/devices/" + device
                + "/vulnerabilities/CVE-2099-9999/exclusion", valid);
        assertThat(notMatched.status()).isEqualTo(409);
        assertThat(notMatched.text("code")).isEqualTo("CVE_NOT_MATCHED");

        // exclusion: the finding is dismissed by it and leaves the counts
        Response excluded = r.owner().api().post(base + "/exclusion", valid);
        assertThat(excluded.status()).as(excluded.body()).isEqualTo(201);
        assertThat(excluded.json().get("matchedVersion").asString()).isEqualTo("1.1.3");
        assertThat(excluded.json().get("matchedSource").asString()).isEqualTo("DEVICE");
        assertThat(r.owner().api().post(base + "/exclusion", valid).text("code")).isEqualTo("ALREADY_EXCLUDED");
        JsonNode dismissed = r.owner().api().get("/api/v1/findings/" + findingId).json().get("finding");
        assertThat(dismissed.get("status").asString()).isEqualTo("FALSE_POSITIVE");
        Response triage = r.owner().api().patch("/api/v1/findings/" + findingId + "/status",
                Map.of("status", "OPEN", "reason", "MOCK"));
        assertThat(triage.status()).isEqualTo(409);
        assertThat(triage.text("code")).isEqualTo("FINDING_EXCLUDED_BY_CVE");
        assertThat(overview(r).get("openFindings").has("CRITICAL")).isFalse();
        assertThat(count(r.owner(), "SELECT count(*) FROM audit_logs WHERE action = 'VULNERABILITY_EXCLUDED'"))
                .isEqualTo(1);

        // same firmware at the next scan: still excluded
        scan(r);
        assertThat(cveFinding(findings(r)).get("status").asString()).isEqualTo("FALSE_POSITIVE");

        // firmware changed (still vulnerable): the system revokes the exclusion, the CVE counts again
        confirm(r, device, "FIRMWARE", "1.1.2");
        scan(r);
        assertThat(cveFinding(findings(r)).get("status").asString()).isEqualTo("OPEN");
        JsonNode history = r.owner().api().get(base + "/exclusions").json();
        assertThat(history).hasSize(1);
        assertThat(history.get(0).get("revokeReason").asString()).isEqualTo("VERSION_CHANGED");
        assertThat(history.get(0).get("newVersion").asString()).isEqualTo("1.1.2");
        assertThat(count(r.owner(), "SELECT count(*) FROM audit_logs WHERE action = 'VULNERABILITY_REINSTATED'"
                + " AND details ->> 'revokeReason' = 'VERSION_CHANGED'")).isEqualTo(1);

        // excluded again, then reinstated by the user (note mandatory)
        assertThat(r.owner().api().post(base + "/exclusion", Map.of("reason", "MITIGATED",
                "note", "MOCK: porta di gestione chiusa")).status()).isEqualTo(201);
        assertThat(cveFinding(findings(r)).get("status").asString()).isEqualTo("ACCEPTED_RISK");
        assertThat(r.owner().api().post(base + "/exclusion/revoke", Map.of("note", "")).status()).isEqualTo(400);
        Response reinstated = r.owner().api().post(base + "/exclusion/revoke",
                Map.of("note", "MOCK: la mitigazione non c'è più"));
        assertThat(reinstated.status()).as(reinstated.body()).isEqualTo(200);
        assertThat(reinstated.json().get("revokeReason").asString()).isEqualTo("USER");
        assertThat(cveFinding(findings(r)).get("status").asString()).isEqualTo("OPEN");
        assertThat(r.owner().api().post(base + "/exclusion/revoke", Map.of("note", "x")).text("code"))
                .isEqualTo("NOT_EXCLUDED");
        assertThat(r.owner().api().get(base + "/exclusions").json()).hasSize(2);
        assertThat(r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerability-exclusions").json()).isEmpty();
        assertThat(r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerability-exclusions?active=false")
                .json()).hasSize(2);

        // the history cannot be rewritten, not even by the database owner of the tenant's rows
        assertThatThrownBy(() -> count(r.owner(), "WITH u AS (UPDATE vulnerability_exclusions SET note = 'x'"
                + " RETURNING 1) SELECT count(*)::int FROM u")).hasMessageContaining("only the revocation");
        assertThatThrownBy(() -> count(r.owner(), "WITH u AS (UPDATE vulnerability_exclusions SET"
                + " revoke_note = 'x' RETURNING 1) SELECT count(*)::int FROM u")).hasMessageContaining("already revoked");
        // row-level security: another tenant sees no exclusion
        assertThat(count(stranger, "SELECT count(*)::int FROM vulnerability_exclusions")).isZero();
        assertThat(count(r.owner(), "SELECT count(*)::int FROM vulnerability_exclusions")).isEqualTo(2);

        // fixed firmware: no match any more, the finding is resolved
        confirm(r, device, "FIRMWARE", "1.1.4");
        scan(r);
        assertThat(cveFinding(findings(r)).get("status").asString()).isEqualTo("RESOLVED");
    }

    @Test
    void deviceCveWithProbableCpeIsOnlyToVerifyWithoutWeightOrAlert() throws Exception {
        feeds();
        Ready r = ready();
        scan(r);
        String device = r.owner().api().get("/api/v1/homes/" + r.home() + "/devices").json().get(0).get("id")
                .asString();
        // firmware confirmed but the CPE written as M20 derives it from the maker "TPLink" (alias)
        confirm(r, device, "CPE", "cpe:2.3:h:tplink:archer_ax21:*:*:*:*:*:*:*:*");
        confirm(r, device, "FIRMWARE", "1.1.3");
        scan(r);
        JsonNode finding = cveFinding(findings(r));
        assertThat(finding).as(findings(r).toString()).isNotNull();
        assertThat(finding.get("type").asString()).isEqualTo("VULNERABILITY_TO_VERIFY");
        JsonNode vuln = r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerabilities").json().get(0);
        assertThat(vuln.get("verification").asString()).isEqualTo("TO_VERIFY");
        assertThat(vuln.get("verificationReason").asString()).isEqualTo("CPE_ALIAS");
        assertThat(vuln.get("priority").get("indicative").asBoolean()).isTrue();
        JsonNode security = overview(r);
        assertThat(security.get("openFindings").has("CRITICAL")).isFalse();
        assertThat(security.get("kevFindings").asInt()).isZero();
        assertThat(security.get("toVerifyFindings").asInt()).isEqualTo(1);
        assertThat(count(r.owner(), "SELECT count(*)::int FROM alerts WHERE type = 'NEW_FINDING'")).isZero();
        // the risk snapshot gives it no weight: the device has no deduction
        assertThat(count(r.owner(), "SELECT count(*)::int FROM risk_snapshots WHERE score = 100")).isPositive();
    }

    private List<String> listedCves(Ready r) {
        List<String> out = new java.util.ArrayList<>();
        r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerabilities").json()
                .forEach(v -> out.add(v.get("cveId").asString()));
        return out;
    }

    @Test
    void excludedCveLeavesTheProductOnlyGroupUntilReinstated() throws Exception {
        feeds();
        Ready r = ready();
        scan(r);
        String device = r.owner().api().get("/api/v1/homes/" + r.home() + "/devices").json().get(0).get("id")
                .asString();
        // CPE confirmed, firmware unknown: both CVEs in one finding to verify (product only)
        confirm(r, device, "CPE", DEVICE_CPE);
        scan(r);
        JsonNode group = null;
        for (JsonNode f : findings(r)) {
            if (f.get("ruleId").asString().equals("cve.device-product-only")) {
                group = f;
            }
        }
        assertThat(group).as(findings(r).toString()).isNotNull();
        assertThat(group.get("type").asString()).isEqualTo("VULNERABILITY_TO_VERIFY");
        assertThat(listedCves(r)).containsExactlyInAnyOrder(CVE, MOCK_CVE);
        JsonNode first = r.owner().api().get("/api/v1/homes/" + r.home() + "/vulnerabilities").json().get(0);
        assertThat(first.get("verificationReason").asString()).isEqualTo("FIRMWARE_UNKNOWN");
        assertThat(overview(r).get("toVerifyFindings").asInt()).isEqualTo(1);

        String base = "/api/v1/devices/" + device + "/vulnerabilities/" + CVE;
        Response excluded = r.owner().api().post(base + "/exclusion", Map.of("reason", "NOT_APPLICABLE",
                "note", "MOCK: servizio non esposto"));
        assertThat(excluded.status()).as(excluded.body()).isEqualTo(201);
        assertThat(excluded.json().get("matchedVersion").isNull()).isTrue();
        // the group stays (the other CVE), without the excluded one, also after the next scan
        assertThat(listedCves(r)).containsExactly(MOCK_CVE);
        assertThat(r.owner().api().post(base + "/exclusion", Map.of("reason", "NOT_APPLICABLE", "note", "x"))
                .text("code")).isEqualTo("ALREADY_EXCLUDED");
        scan(r);
        assertThat(listedCves(r)).containsExactly(MOCK_CVE);
        JsonNode stillGroup = r.owner().api().get("/api/v1/findings/" + group.get("id").asString()).json();
        assertThat(stillGroup.get("finding").get("status").asString()).isEqualTo("OPEN");

        // reinstated: back in the group at the next scan
        assertThat(r.owner().api().post(base + "/exclusion/revoke", Map.of("note", "MOCK: ricontrollare"))
                .status()).isEqualTo(200);
        scan(r);
        assertThat(listedCves(r)).containsExactlyInAnyOrder(CVE, MOCK_CVE);
    }
}
