package com.shsc.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.UUID;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;

import com.shsc.support.PostgresTestContainer;

/**
 * V028 (M21) on a database that already has data: a throw-away database of the test container is
 * migrated to V027, filled with [MOCK] findings as M10 stored them, then migrated to the latest
 * version. The CVE findings that were not confirmed become VULNERABILITY_TO_VERIFY (the same
 * classification as a new analysis), everything else is unchanged, the legacy CVE rows get
 * source SERVICE and no stored verification (derived when read). The parent rows are not created:
 * the legacy rows are inserted with the foreign keys disabled (session_replication_role).
 */
class MigrationV028UpgradeTest {

    private static final String DB = "shsc_m21_upgrade";

    private static String url(String db) {
        String base = PostgresTestContainer.POSTGRES.getJdbcUrl();
        return base.substring(0, base.lastIndexOf('/') + 1) + db;
    }

    private static Connection admin(String db) throws SQLException {
        return DriverManager.getConnection(url(db), PostgresTestContainer.POSTGRES.getUsername(),
                PostgresTestContainer.POSTGRES.getPassword());
    }

    private static Flyway flyway(String target) {
        return Flyway.configure()
                .dataSource(url(DB), PostgresTestContainer.MIGRATOR_USER, PostgresTestContainer.MIGRATOR_PASSWORD)
                .schemas("shsc").defaultSchema("shsc").createSchemas(false).locations("classpath:db/migration")
                .placeholders(Map.of("appRole", PostgresTestContainer.APP_USER)).target(target).load();
    }

    private static String fingerprint(int n) {
        return String.format("%064x", n);
    }

    private static void finding(Statement s, UUID id, String rule, String type, String cve, int n) throws SQLException {
        s.execute("INSERT INTO shsc.findings (id, tenant_id, home_id, device_id, rule_id, rule_version, fingerprint,"
                + " title_key, recommendation_key, severity, finding_type, confidence, source, cve_id,"
                + " first_detected_at, last_detected_at, first_scan_id, last_scan_id) VALUES ('" + id + "',"
                + " '00000000-0000-7000-8000-0000000000a1', '00000000-0000-7000-8000-0000000000a2',"
                + " '00000000-0000-7000-8000-0000000000a3', '" + rule + "', 1, '" + fingerprint(n) + "',"
                + " 'findings.rule.mock.title', 'findings.rule.mock.recommendation', 'HIGH', '" + type + "', 'LOW',"
                + " 'MOCK', " + (cve == null ? "NULL" : "'" + cve + "'") + ", now(), now(),"
                + " '00000000-0000-7000-8000-0000000000a4', '00000000-0000-7000-8000-0000000000a4')");
    }

    /** [MOCK] device_vulnerabilities row; verification null = row written before V028. */
    private static void cveRow(Statement s, String cve, UUID finding, String source, String verification,
            String reason) throws SQLException {
        String columns = verification == null && source == null ? "" : ", source, verification, verification_reason";
        String values = verification == null && source == null ? ""
                : ", '" + source + "', " + (verification == null ? "NULL" : "'" + verification + "'") + ", "
                        + (reason == null ? "NULL" : "'" + reason + "'");
        s.execute("INSERT INTO shsc.device_vulnerabilities (tenant_id, device_id, cve_id, finding_id,"
                + " match_quality, matched_cpe, product, version, scan_id" + columns + ") VALUES"
                + " ('00000000-0000-7000-8000-0000000000a1', '00000000-0000-7000-8000-0000000000a3',"
                + " '" + cve + "', '" + finding + "', 'VERSION_RANGE', 'cpe:2.3:a:mock:mock:*:*:*:*:*:*:*:*',"
                + " 'mock', '1.0', '00000000-0000-7000-8000-0000000000a4'" + values + ")");
    }

    /** "source verification reason" of the row of this CVE. */
    private static String cveRow(Statement s, String cve) throws SQLException {
        try (ResultSet rs = s.executeQuery("SELECT source, verification, verification_reason"
                + " FROM shsc.device_vulnerabilities WHERE cve_id = '" + cve + "'")) {
            rs.next();
            return rs.getString(1) + " " + rs.getString(2) + " " + rs.getString(3);
        }
    }

    private static String type(Statement s, UUID id) throws SQLException {
        try (ResultSet rs = s.executeQuery("SELECT finding_type FROM shsc.findings WHERE id = '" + id + "'")) {
            rs.next();
            return rs.getString(1);
        }
    }

    @Test
    void legacyCveFindingsAreClassifiedAsTheNewAnalysisDoes() throws SQLException {
        try (Connection c = admin("shsc"); Statement s = c.createStatement()) {
            s.execute("DROP DATABASE IF EXISTS " + DB);
            s.execute("CREATE DATABASE " + DB);
        }
        try (Connection c = admin(DB); Statement s = c.createStatement()) {
            // same setup as infrastructure/docker/postgres/init/01-roles.sh, for this database
            s.execute("GRANT CONNECT, CREATE, TEMPORARY ON DATABASE " + DB + " TO " + PostgresTestContainer.MIGRATOR_USER);
            s.execute("GRANT CONNECT, TEMPORARY ON DATABASE " + DB + " TO " + PostgresTestContainer.APP_USER);
            s.execute("CREATE SCHEMA shsc AUTHORIZATION " + PostgresTestContainer.MIGRATOR_USER);
            s.execute("GRANT USAGE ON SCHEMA shsc TO " + PostgresTestContainer.APP_USER);
        }
        assertThat(flyway("27").migrate().targetSchemaVersion).isEqualTo("027");

        UUID versionMatch = UUID.randomUUID();
        UUID productOnly = UUID.randomUUID();
        UUID confirmed = UUID.randomUUID();
        UUID configuration = UUID.randomUUID();
        UUID firmware = UUID.randomUUID();
        try (Connection c = admin(DB); Statement s = c.createStatement()) {
            s.execute("SET session_replication_role = replica"); // no parent rows: foreign keys off
            finding(s, versionMatch, "cve.version-match", "POTENTIAL_RISK", "CVE-2099-5001", 1);
            finding(s, productOnly, "cve.product-only", "POTENTIAL_RISK", null, 2);
            finding(s, confirmed, "cve.version-match", "CONFIRMED_VULNERABILITY", "CVE-2099-5002", 3);
            finding(s, configuration, "http.login-cleartext", "POTENTIAL_RISK", null, 4);
            s.execute("INSERT INTO shsc.vulnerabilities (cve_id, description, synced_at)"
                    + " VALUES ('CVE-2099-5001', 'MOCK', now())");
            // legacy rows (no verification): of a CVE not confirmed and of the confirmed one
            cveRow(s, "CVE-2099-5001", versionMatch, null, null, null);
            cveRow(s, "CVE-2099-5002", confirmed, null, null, null);
        }

        assertThat(flyway("28").migrate().targetSchemaVersion).isEqualTo("028");
        try (Connection c = admin(DB); Statement s = c.createStatement()) {
            assertThat(type(s, versionMatch)).isEqualTo("VULNERABILITY_TO_VERIFY");
            assertThat(type(s, confirmed)).isEqualTo("CONFIRMED_VULNERABILITY"); // V028 keeps it
            assertThat(cveRow(s, "CVE-2099-5001")).isEqualTo("SERVICE null null");
            assertThat(cveRow(s, "CVE-2099-5002")).isEqualTo("SERVICE null null");
            // [MOCK] rows written by M21 (V028): reasons of CVEs to verify, a confirmed service CVE, firmware
            s.execute("SET session_replication_role = replica");
            cveRow(s, "CVE-2099-5004", productOnly, "SERVICE", "TO_VERIFY", "PRODUCT_ONLY");
            cveRow(s, "CVE-2099-5005", versionMatch, "SERVICE", "TO_VERIFY", "VERSION_NOT_RELIABLE"); // HTTP
            cveRow(s, "CVE-2099-5006", confirmed, "SERVICE", "CONFIRMED", null);
            cveRow(s, "CVE-2099-5003", firmware, "DEVICE", "CONFIRMED", null);
            // [MOCK] device firmware CVE confirmed by M21 and an open alert of the confirmed service CVE
            finding(s, firmware, "cve.device-firmware", "CONFIRMED_VULNERABILITY", "CVE-2099-5003", 5);
            s.execute("INSERT INTO shsc.alerts (tenant_id, home_id, device_id, type, severity, dedup_key, first_at, last_at,"
                    + " payload)"
                    + " VALUES ('00000000-0000-7000-8000-0000000000a1', '00000000-0000-7000-8000-0000000000a2',"
                    + " '00000000-0000-7000-8000-0000000000a3', 'NEW_FINDING', 'HIGH', 'finding:" + confirmed
                    + "', now(), now(), '{}')");
        }

        flyway("latest").migrate();

        try (Connection c = admin(DB); Statement s = c.createStatement()) {
            assertThat(type(s, versionMatch)).isEqualTo("VULNERABILITY_TO_VERIFY");
            assertThat(type(s, productOnly)).isEqualTo("VULNERABILITY_TO_VERIFY");
            // V029 (ADR-090): a banner CVE is never confirmed, also when stored before
            assertThat(type(s, confirmed)).isEqualTo("VULNERABILITY_TO_VERIFY");
            assertThat(type(s, firmware)).isEqualTo("CONFIRMED_VULNERABILITY"); // device firmware unchanged
            assertThat(type(s, configuration)).isEqualTo("POTENTIAL_RISK"); // configuration rules keep 0.6
            try (ResultSet rs = s.executeQuery("SELECT confidence, params->>'verificationReason'"
                    + " FROM shsc.findings WHERE id = '" + confirmed + "'")) {
                rs.next();
                assertThat(rs.getString(1)).isEqualTo("MEDIUM");
                assertThat(rs.getString(2)).isEqualTo("SERVICE_BANNER_ONLY");
            }
            try (ResultSet rs = s.executeQuery("SELECT count(*) FROM shsc.alerts WHERE resolved_at IS NULL")) {
                rs.next();
                assertThat(rs.getInt(1)).isZero();
            }
            // V029 touches only the service CVEs that were confirmed (stored, or derived from the finding)
            assertThat(cveRow(s, "CVE-2099-5002")).isEqualTo("SERVICE TO_VERIFY SERVICE_BANNER_ONLY");
            assertThat(cveRow(s, "CVE-2099-5006")).isEqualTo("SERVICE TO_VERIFY SERVICE_BANNER_ONLY");
            assertThat(cveRow(s, "CVE-2099-5001")).isEqualTo("SERVICE null null"); // derived: TO_VERIFY
            assertThat(cveRow(s, "CVE-2099-5004")).isEqualTo("SERVICE TO_VERIFY PRODUCT_ONLY");
            assertThat(cveRow(s, "CVE-2099-5005")).isEqualTo("SERVICE TO_VERIFY VERSION_NOT_RELIABLE");
            assertThat(cveRow(s, "CVE-2099-5003")).isEqualTo("DEVICE CONFIRMED null");
            try (ResultSet rs = s.executeQuery("SELECT count(*) FROM shsc.findings WHERE exclusion_id IS NOT NULL")) {
                rs.next();
                assertThat(rs.getInt(1)).isZero();
            }
        }
        try (Connection c = admin("shsc"); Statement s = c.createStatement()) {
            s.execute("DROP DATABASE " + DB + " WITH (FORCE)");
        }
    }
}
