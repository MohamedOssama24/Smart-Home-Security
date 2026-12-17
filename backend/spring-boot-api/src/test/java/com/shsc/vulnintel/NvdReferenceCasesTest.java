package com.shsc.vulnintel;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import com.shsc.findings.CveVerification;
import com.shsc.findings.CveVerification.Field;
import com.shsc.findings.CveVerification.Verdict;
import com.shsc.vulnintel.CpeDictionary.CpeProduct;
import com.shsc.vulnintel.CpeDictionary.DeviceEntry;
import com.shsc.vulnintel.VulnerabilityMatcher.Match;
import com.shsc.vulnintel.VulnerabilityMatcher.Quality;
import com.shsc.vulnintel.VulnerabilityRepository.Cve;
import com.shsc.vulnintel.VulnerabilityRepository.CpeMatch;
import com.shsc.vulnintel.VulnerabilityRepository.StoredMatch;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * M21 realistic cases (docs/32-CVE.md §11): real NVD CVE API 2.0 records (downloaded from
 * services.nvd.nist.gov on 2026-11-25, unchanged, in src/test/resources/vulnintel/nvd) parsed by the
 * production parser, matched with the release dictionary and classified as the analysis does.
 * KEV comes from the record's cisaExploitAdd (the sync reads it from the CISA catalog).
 */
class NvdReferenceCasesTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final VulnerabilityMatcher MATCHER = new VulnerabilityMatcher();
    private static final List<String> RECORDS = List.of("CVE-2023-1389", "CVE-2016-6277", "CVE-2019-17621",
            "CVE-2024-6387", "CVE-2023-38408");
    private static CpeDictionary dictionary;
    private static final Map<CpeProduct, List<StoredMatch>> CRITERIA = new HashMap<>();

    @BeforeAll
    static void load() throws IOException {
        dictionary = new CpeDictionary(JSON);
        Set<CpeProduct> products = Set.copyOf(dictionary.products());
        for (String id : RECORDS) {
            byte[] body;
            try (InputStream in = new ClassPathResource("vulnintel/nvd/" + id + ".json").getInputStream()) {
                body = in.readAllBytes();
            }
            boolean kev = JSON.readTree(body).path("vulnerabilities").get(0).path("cve").has("cisaExploitAdd");
            for (Cve cve : FeedParsers.nvd(JSON, body, products).cves()) {
                boolean disputed = cve.description() != null && cve.description().startsWith("** DISPUTED **");
                for (CpeMatch m : cve.matches()) {
                    CRITERIA.computeIfAbsent(new CpeProduct(m.vendor(), m.product()), k -> new ArrayList<>())
                            .add(new StoredMatch(cve.id(), m, cve.severity(), cve.cvssScore(), kev, disputed,
                                    cve.cwe().isEmpty() ? null : cve.cwe().get(0)));
                }
            }
        }
    }

    /** Device route as SecurityAnalyzer.deviceCandidates: CPE and firmware as M20 stores them. */
    private static Map<String, Verdict> device(String cpe, String cpeStatus, String firmware, String firmwareStatus) {
        Optional<DeviceEntry> entry = dictionary.device(cpe);
        if (entry.isEmpty()) {
            return Map.of();
        }
        DeviceEntry e = entry.get();
        Optional<String> version = e.firmwareVersion(firmware);
        String hardware = e.hardware().vendor() + ":" + e.hardware().product();
        Map<String, Verdict> out = new HashMap<>();
        for (Match m : MATCHER.matchDevice(e, version.orElse(null), p -> CRITERIA.getOrDefault(p, List.of()))) {
            out.put(m.cveId(), CveVerification.ofDevice(m, new Field(cpe, cpeStatus, false), e.exactHardware(),
                    firmware == null ? null : new Field(firmware, firmwareStatus, false), version.isPresent(),
                    hardware));
        }
        return out;
    }

    private static Map<String, Match> service(String product, String version) {
        Map<String, Match> out = new HashMap<>();
        dictionary.lookup("ssh", product).ifPresent(e -> MATCHER.match(e, version,
                p -> CRITERIA.getOrDefault(p, List.of())).forEach(m -> out.put(m.cveId(), m)));
        return out;
    }

    private static final String AX21 = "cpe:2.3:h:tp-link:archer_ax21:-:*:*:*:*:*:*:*";
    private static final String R7000 = "cpe:2.3:h:netgear:r7000:-:*:*:*:*:*:*:*";
    private static final String DIR859 = "cpe:2.3:h:dlink:dir-859:-:*:*:*:*:*:*:*";

    @Test
    void parserKeepsOnlyTheCriteriaOfTheDictionaryWithTheirHardwarePlatform() {
        List<StoredMatch> ax21 = CRITERIA.get(new CpeProduct("tp-link", "archer_ax21_firmware"));
        assertThat(ax21).singleElement().satisfies(s -> {
            assertThat(s.cveId()).isEqualTo("CVE-2023-1389");
            assertThat(s.match().requiresPlatform()).isTrue();
            assertThat(s.match().platforms()).containsExactly("tp-link:archer_ax21");
            assertThat(s.match().endExcluding()).isEqualTo("1.1.4");
            assertThat(s.kev()).isTrue();
            assertThat(s.cwe()).isEqualTo("CWE-77");
        });
        // CVE-2016-6277 lists 11 Netgear models: only the R7000 firmware of the dictionary is kept
        assertThat(CRITERIA.get(new CpeProduct("netgear", "r7000_firmware")))
                .extracting(s -> s.match().platforms()).containsExactly(List.of("netgear:r7000"));
        assertThat(CRITERIA.keySet()).noneMatch(p -> p.product().equals("r6400_firmware"));
        // the hardware criteria are not vulnerable in the NVD: never matched by themselves
        assertThat(CRITERIA.get(new CpeProduct("tp-link", "archer_ax21"))).isNull();
    }

    @Test
    void tpLinkArcherAx21Cve20231389() {
        // confirmed: CPE and firmware verified, 1.1.3 < 1.1.4 on its own hardware (KEV)
        assertThat(device(AX21, "VERIFIED", "1.1.3", "VERIFIED")).containsOnlyKeys("CVE-2023-1389")
                .allSatisfy((k, v) -> assertThat(v.confirmed()).isTrue());
        // fixed firmware: no match at all
        assertThat(device(AX21, "VERIFIED", "1.1.4", "VERIFIED")).isEmpty();
        assertThat(device(AX21, "VERIFIED", "V1.2.0", "VERIFIED")).isEmpty();
        // CPE derived by M20 (always PROBABLE): to verify, never confirmed
        assertThat(device(AX21, "PROBABLE", "1.1.3", "VERIFIED").get("CVE-2023-1389"))
                .isEqualTo(new Verdict(false, CveVerification.CPE_PROBABLE));
        // firmware as TP-Link writes it (with the build): not readable as the NVD version
        assertThat(device(AX21, "VERIFIED", "1.1.3 Build 20220419 rel.48347(5553)", "VERIFIED")
                .get("CVE-2023-1389")).isEqualTo(new Verdict(false, CveVerification.VERSION_UNPARSABLE));
        // firmware not verified / unknown
        assertThat(device(AX21, "VERIFIED", "1.1.3", "PROBABLE").get("CVE-2023-1389"))
                .isEqualTo(new Verdict(false, CveVerification.FIRMWARE_PROBABLE));
        assertThat(device(AX21, "VERIFIED", null, null).get("CVE-2023-1389"))
                .isEqualTo(new Verdict(false, CveVerification.FIRMWARE_UNKNOWN));
        // CPE written as M20 derives it from "TPLink" (alias): to verify
        assertThat(device("cpe:2.3:h:tplink:archer_ax21:*:*:*:*:*:*:*:*", "VERIFIED", "1.1.3", "VERIFIED")
                .get("CVE-2023-1389")).isEqualTo(new Verdict(false, CveVerification.CPE_ALIAS));
        // another TP-Link model: not in the dictionary, nothing (never a vendor-only match)
        assertThat(device("cpe:2.3:h:tp-link:archer_ax55:-:*:*:*:*:*:*:*", "VERIFIED", "1.1.3", "VERIFIED"))
                .isEmpty();
    }

    @Test
    void netgearR7000Cve20166277() {
        // NVD bound "1.0.7.2_1.1.93" (included)
        assertThat(device(R7000, "VERIFIED", "V1.0.7.2_1.1.93", "VERIFIED").get("CVE-2016-6277").confirmed())
                .isTrue();
        assertThat(device(R7000, "VERIFIED", "1.0.7.2_1.1.92", "VERIFIED").get("CVE-2016-6277").confirmed())
                .isTrue();
        assertThat(device(R7000, "VERIFIED", "1.0.7.6_1.1.99", "VERIFIED")).isEmpty();
        assertThat(device(R7000, "VERIFIED", "V1.0.11.216_2.0.97", "VERIFIED")).isEmpty();
        // another Netgear model of the same CVE: not in the dictionary
        assertThat(device("cpe:2.3:h:netgear:r6400:-:*:*:*:*:*:*:*", "VERIFIED", "1.0.1.10", "VERIFIED"))
                .isEmpty();
    }

    @Test
    void dlinkDir859Cve201917621() {
        assertThat(device(DIR859, "VERIFIED", "1.05B03", "VERIFIED").get("CVE-2019-17621").confirmed()).isTrue();
        assertThat(device(DIR859, "VERIFIED", "1.04", "VERIFIED").get("CVE-2019-17621").confirmed()).isTrue();
        // 1.06B01 is listed only as "1.06b01 beta1": the release firmware is not that version
        assertThat(device(DIR859, "VERIFIED", "1.06B01", "VERIFIED")).isEmpty();
        assertThat(device(DIR859, "VERIFIED", "1.07B03", "VERIFIED")).isEmpty();
        // "D-Link" as M20 derives it: alias of the NVD vendor "dlink", to verify
        assertThat(device("cpe:2.3:h:d-link:dir-859:*:*:*:*:*:*:*:*", "VERIFIED", "1.05B03", "VERIFIED")
                .get("CVE-2019-17621")).isEqualTo(new Verdict(false, CveVerification.CPE_ALIAS));
        // DIR-822 of the same CVE: not in the dictionary
        assertThat(device("cpe:2.3:h:dlink:dir-822:-:*:*:*:*:*:*:*", "VERIFIED", "2.00", "VERIFIED")).isEmpty();
    }

    @Test
    void openSshRegresshionCve20246387AndCve202338408() {
        Map<String, Match> vulnerable = service("OpenSSH", "9.6p1");
        assertThat(vulnerable).containsKey("CVE-2024-6387");
        assertThat(vulnerable.get("CVE-2024-6387").quality()).isEqualTo(Quality.VERSION_RANGE);
        // ADR-090: in the vulnerable range, but a banner never proves the patch level
        assertThat(CveVerification.ofService(vulnerable.get("CVE-2024-6387"), "HIGH", "CONFIRMED", "9.6p1",
                "SSH-2.0-OpenSSH_9.6p1")).isEqualTo(new Verdict(false, CveVerification.SERVICE_BANNER_ONLY));
        // Ubuntu 24.04 fixed it in its 9.6p1 package (USN-6859-1) without changing "9.6p1"
        assertThat(CveVerification.ofService(vulnerable.get("CVE-2024-6387"), "HIGH", "CONFIRMED", "9.6p1",
                "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"))
                .isEqualTo(new Verdict(false, CveVerification.SERVICE_DISTRO_BUILD));
        // banner of a service not confirmed by the protocol: to verify
        assertThat(CveVerification.ofService(vulnerable.get("CVE-2024-6387"), "HIGH", "PROBABLE", "9.6p1",
                "SSH-2.0-OpenSSH_9.6p1")).isEqualTo(new Verdict(false, CveVerification.SERVICE_UNCONFIRMED));
        assertThat(service("OpenSSH", "8.5p1")).containsKey("CVE-2024-6387");
        // fixed (9.8p1) and the unaffected 7.x/8.0-8.4 series
        assertThat(service("OpenSSH", "9.8p1")).doesNotContainKey("CVE-2024-6387");
        assertThat(service("OpenSSH", "7.4p1")).doesNotContainKey("CVE-2024-6387");
        // CVE-2023-38408: before 9.3p2
        assertThat(service("OpenSSH", "9.3p1").get("CVE-2023-38408").quality()).isEqualTo(Quality.EXACT_VERSION);
        assertThat(service("OpenSSH", "9.2p1")).containsKey("CVE-2023-38408");
        assertThat(service("OpenSSH", "9.3p2")).doesNotContainKey("CVE-2023-38408");
        // unknown version: only "product only", which is never confirmed
        service("OpenSSH", null).values().forEach(m -> {
            assertThat(m.quality()).isEqualTo(Quality.PRODUCT_ONLY);
            assertThat(CveVerification.ofService(m, "HIGH", "CONFIRMED", null, "SSH-2.0-OpenSSH").confirmed())
                    .isFalse();
        });
    }

    /** CVE-2024-6387 verdict for an SSH banner, product/version split as the agent does (services.go). */
    private static Optional<Verdict> regreSSHion(String banner) {
        String software = banner.split("-", 3)[2].trim().split(" ")[0];
        int sep = software.indexOf('_');
        String product = sep < 0 ? software : software.substring(0, sep);
        String version = sep < 0 ? null : software.substring(sep + 1);
        Match m = service(product, version).get("CVE-2024-6387");
        return Optional.ofNullable(m).map(x -> CveVerification.ofService(x, "HIGH", "CONFIRMED", version, banner));
    }

    /** ADR-090: real banners against the real NVD record; never confirmed, patched builds not matched. */
    @Test
    void sshBannersOfDistributionsAreNeverConfirmed() {
        // distribution builds that backport the fix keep the vulnerable upstream number
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"))
                .contains(new Verdict(false, CveVerification.SERVICE_DISTRO_BUILD));
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"))
                .contains(new Verdict(false, CveVerification.SERVICE_DISTRO_BUILD));
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.6 FreeBSD-20240104"))
                .contains(new Verdict(false, CveVerification.SERVICE_DISTRO_BUILD));
        // Alpine (and RHEL) backport without any tag in the banner: indistinguishable from upstream
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.7p1"))
                .contains(new Verdict(false, CveVerification.SERVICE_BANNER_ONLY));
        assertThat(regreSSHion("SSH-2.0-OpenSSH_8.5p1"))
                .contains(new Verdict(false, CveVerification.SERVICE_BANNER_ONLY));
        // patched upstream versions and distribution builds of them: no CVE at all
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.8p1")).isEmpty();
        assertThat(regreSSHion("SSH-2.0-OpenSSH_9.9p1 Ubuntu-3ubuntu3")).isEmpty();
        assertThat(regreSSHion("SSH-2.0-OpenSSH_10.0p2 Debian-5")).isEmpty();
        // series before the regression (8.4p1 and older, except < 4.4p1): not affected
        assertThat(regreSSHion("SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7")).isEmpty();
        // incomplete or non-numeric versions: never confirmed, whatever the matcher does with them
        for (String banner : List.of("SSH-2.0-OpenSSH_9", "SSH-2.0-OpenSSH_for_Windows_8.1", "SSH-2.0-OpenSSH")) {
            regreSSHion(banner).ifPresent(v -> {
                assertThat(v.confirmed()).as(banner).isFalse();
                assertThat(v.reason()).as(banner).isIn(CveVerification.VERSION_INCOMPLETE,
                        CveVerification.PRODUCT_ONLY);
            });
        }
    }
}
