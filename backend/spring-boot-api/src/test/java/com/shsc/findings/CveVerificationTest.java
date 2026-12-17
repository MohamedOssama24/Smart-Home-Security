package com.shsc.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.shsc.findings.CveVerification.Field;
import com.shsc.findings.CveVerification.Verdict;
import com.shsc.vulnintel.VulnerabilityMatcher.Match;
import com.shsc.vulnintel.VulnerabilityMatcher.Quality;

/** M21 (ADR-089): confirmed / to-verify rules, CVSS + KEV + EPSS priority, remediation. [MOCK] CVE ids. */
class CveVerificationTest {

    private static final String HW = "mockvendor:mock_router";
    private static final Field CPE_OK = new Field("cpe:2.3:h:mockvendor:mock_router:-:*:*:*:*:*:*:*", "VERIFIED", false);
    private static final Field FW_OK = new Field("1.2.3", "VERIFIED", false);

    private static Match match(Quality q, boolean platform, List<String> platforms, boolean disputed, String fixed) {
        return new Match("CVE-2099-3001", q, "cpe:2.3:o:mockvendor:mock_router_firmware:*:*:*:*:*:*:*:*", "HIGH",
                new BigDecimal("8.1"), false, platform, platforms, disputed, "CWE-78", fixed, false);
    }

    private static Verdict device(Match m, Field cpe, boolean exact, Field fw, boolean readable) {
        return CveVerification.ofDevice(m, cpe, exact, fw, readable, HW);
    }

    @Test
    void deviceCveIsConfirmedOnlyWithVerifiedCpeAndFirmwareInRange() {
        Match range = match(Quality.VERSION_RANGE, false, List.of(), false, "1.2.4");
        assertThat(device(range, CPE_OK, true, FW_OK, true)).isEqualTo(new Verdict(true, null));
        // an AND configuration on our own hardware is confirmed, on unknown hardware it is not
        assertThat(device(match(Quality.VERSION_RANGE, true, List.of(HW), false, null), CPE_OK, true, FW_OK, true)
                .confirmed()).isTrue();
        assertThat(device(match(Quality.VERSION_RANGE, true, List.of("*"), false, null), CPE_OK, true, FW_OK, true)
                .reason()).isEqualTo(CveVerification.PLATFORM_UNKNOWN);
    }

    @Test
    void everyMissingConditionGivesItsReason() {
        Match range = match(Quality.VERSION_RANGE, false, List.of(), false, null);
        assertThat(device(range, new Field(CPE_OK.value(), "PROBABLE", false), true, FW_OK, true).reason())
                .isEqualTo(CveVerification.CPE_PROBABLE); // derived from maker/model: always PROBABLE (M20)
        assertThat(device(range, new Field(CPE_OK.value(), "VERIFIED", true), true, FW_OK, true).reason())
                .isEqualTo(CveVerification.CPE_CONFLICT);
        assertThat(device(range, CPE_OK, false, FW_OK, true).reason()).isEqualTo(CveVerification.CPE_ALIAS);
        assertThat(device(range, CPE_OK, true, null, false).reason()).isEqualTo(CveVerification.FIRMWARE_UNKNOWN);
        assertThat(device(range, CPE_OK, true, new Field("1.2.3", "PROBABLE", false), true).reason())
                .isEqualTo(CveVerification.FIRMWARE_PROBABLE);
        assertThat(device(range, CPE_OK, true, new Field("1.2.3", "VERIFIED", true), true).reason())
                .isEqualTo(CveVerification.FIRMWARE_CONFLICT);
        assertThat(device(range, CPE_OK, true, new Field("1.2.3 Build 2026", "VERIFIED", false), false).reason())
                .isEqualTo(CveVerification.VERSION_UNPARSABLE);
        assertThat(device(match(Quality.PRODUCT_ONLY, false, List.of(), false, null), CPE_OK, true, FW_OK, true)
                .reason()).isEqualTo(CveVerification.PRODUCT_ONLY);
        assertThat(device(match(Quality.EXACT_VERSION, false, List.of(), true, null), CPE_OK, true, FW_OK, true)
                .reason()).isEqualTo(CveVerification.DISPUTED);
    }

    private static String service(Match m, String confidence, String status) {
        CveVerification.Verdict v = CveVerification.ofService(m, confidence, status, "9.6p1", "SSH-2.0-OpenSSH_9.6p1");
        assertThat(v.confirmed()).isFalse();
        return v.reason();
    }

    @Test
    void serviceCvesAreNeverConfirmedAndKeepTheM10Reasons() {
        Match exact = match(Quality.EXACT_VERSION, false, List.of(), false, null);
        // ADR-090: even the best banner (HIGH, confirmed service, upstream format) is to verify
        assertThat(service(exact, "HIGH", "CONFIRMED")).isEqualTo(CveVerification.SERVICE_BANNER_ONLY);
        assertThat(service(exact, "MEDIUM", "CONFIRMED")).isEqualTo(CveVerification.VERSION_NOT_RELIABLE);
        assertThat(service(exact, "HIGH", "PROBABLE")).isEqualTo(CveVerification.SERVICE_UNCONFIRMED);
        assertThat(service(match(Quality.EXACT_VERSION, true, List.of(), false, null), "HIGH", "CONFIRMED"))
                .isEqualTo(CveVerification.PLATFORM_UNKNOWN);
        assertThat(service(match(Quality.EXACT_VERSION, false, List.of(), true, null), "HIGH", "CONFIRMED"))
                .isEqualTo(CveVerification.DISPUTED);
        assertThat(service(match(Quality.PRODUCT_ONLY, false, List.of(), false, null), "HIGH", "CONFIRMED"))
                .isEqualTo(CveVerification.PRODUCT_ONLY);
    }

    @Test
    void priorityFromCvssKevAndEpss() {
        // examples of docs/32-CVE.md §5
        assertThat(VulnerabilityPriority.of(new BigDecimal("9.8"), false, new BigDecimal("0.6"), true))
                .satisfies(p -> {
                    assertThat(p.score()).isEqualTo(74);
                    assertThat(p.level()).isEqualTo("P1");
                });
        assertThat(VulnerabilityPriority.of(new BigDecimal("9.8"), false, new BigDecimal("0.001"), true).level())
                .isEqualTo("P2");
        assertThat(VulnerabilityPriority.of(new BigDecimal("7.5"), false, new BigDecimal("0.2"), true).score())
                .isEqualTo(55);
        assertThat(VulnerabilityPriority.of(new BigDecimal("2.0"), true, null, true).level()).isEqualTo("P1"); // KEV
        VulnerabilityPriority.Priority missing = VulnerabilityPriority.of(null, false, null, false);
        assertThat(missing.score()).isEqualTo(30);
        assertThat(missing.level()).isEqualTo("P3");
        assertThat(missing.cvssMissing()).isTrue();
        assertThat(missing.epssMissing()).isTrue();
        assertThat(missing.indicative()).isTrue();
        assertThat(VulnerabilityPriority.of(BigDecimal.TEN, true, BigDecimal.ONE, true).score()).isEqualTo(100);
    }

    @Test
    void remediationIsDeterministic() {
        assertThat(Remediation.of(match(Quality.VERSION_RANGE, false, List.of(), false, "1.2.4"), true))
                .isEqualTo(Remediation.UPDATE_FIRMWARE);
        assertThat(Remediation.of(match(Quality.EXACT_VERSION, false, List.of(), false, null), true))
                .isEqualTo(Remediation.DISABLE_SERVICE);
        Match kev = new Match("CVE-2099-3002", Quality.EXACT_VERSION, "cpe:2.3:o:x:y:1:*:*:*:*:*:*:*", "HIGH", null,
                true, false, List.of(), false, null, null, false);
        assertThat(Remediation.of(kev, false)).isEqualTo(Remediation.ISOLATE_DEVICE);
        assertThat(Remediation.of(match(Quality.EXACT_VERSION, false, List.of(), false, null), false))
                .isEqualTo(Remediation.CHECK_VENDOR);
    }
}
