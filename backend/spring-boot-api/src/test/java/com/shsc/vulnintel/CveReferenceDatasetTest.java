package com.shsc.vulnintel;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import com.shsc.findings.CveVerification;
import com.shsc.vulnintel.CpeDictionary.CpeProduct;
import com.shsc.vulnintel.CpeDictionary.DeviceEntry;
import com.shsc.vulnintel.VulnerabilityMatcher.Match;
import com.shsc.vulnintel.VulnerabilityRepository.CpeMatch;
import com.shsc.vulnintel.VulnerabilityRepository.StoredMatch;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * M21 acceptance (docs/32-CVE.md §11): on the reference dataset, no CVE is confirmed unless it is
 * expected (0 false positives), every expected confirmed CVE is found, the CVEs to verify are the
 * expected ones and the absent ones are never matched. [MOCK] dataset (vendor mockvendor, CVE-2099-*).
 * Also checks the curated dictionary and the vendor list of the release.
 */
class CveReferenceDatasetTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final VulnerabilityMatcher MATCHER = new VulnerabilityMatcher();

    private static JsonNode dataset() throws IOException {
        try (InputStream in = new ClassPathResource("vulnintel/cve-reference-dataset.json").getInputStream()) {
            return JSON.readTree(in);
        }
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.path(field);
        return v.isMissingNode() || v.isNull() ? null : v.asString();
    }

    private static List<String> strings(JsonNode n) {
        List<String> out = new ArrayList<>();
        n.forEach(v -> out.add(v.asString()));
        return out;
    }

    @Test
    void referenceDatasetHasNoFalsePositiveAmongConfirmedCves() throws IOException {
        JsonNode data = dataset();
        List<CpeDictionary.DeviceFile> devices = new ArrayList<>();
        for (JsonNode d : data.path("devices")) {
            devices.add(new CpeDictionary.DeviceFile(text(d, "id"), text(d, "hardware"), strings(d.path("aliases")),
                    strings(d.path("firmware")), text(d, "versionPattern")));
        }
        CpeDictionary dictionary = new CpeDictionary(new CpeDictionary.DictionaryFile("mock-1", "MOCK", List.of(),
                "MOCK devices", devices));
        Map<CpeProduct, List<StoredMatch>> criteria = new HashMap<>();
        for (JsonNode c : data.path("criteria")) {
            CpeMatch parsed = FeedParsers.cpe(text(c, "cpe23"), text(c, "startIncluding"), text(c, "startExcluding"),
                    text(c, "endIncluding"), text(c, "endExcluding"), c.path("requiresPlatform").asBoolean(false));
            CpeMatch m = new CpeMatch(parsed.cpe23(), parsed.part(), parsed.vendor(), parsed.product(),
                    parsed.version(), parsed.update(), parsed.startIncluding(), parsed.startExcluding(),
                    parsed.endIncluding(), parsed.endExcluding(), parsed.requiresPlatform(),
                    strings(c.path("platforms")));
            criteria.computeIfAbsent(new CpeProduct(m.vendor(), m.product()), k -> new ArrayList<>())
                    .add(new StoredMatch(text(c, "cve"), m, "HIGH", new BigDecimal("8.0"), false,
                            c.path("disputed").asBoolean(false), null));
        }
        int confirmedTotal = 0;
        List<String> falsePositives = new ArrayList<>();
        for (JsonNode k : data.path("cases")) {
            String name = text(k, "name");
            Set<String> confirmed = new TreeSet<>();
            Set<String> toVerify = new TreeSet<>();
            Optional<DeviceEntry> entry = dictionary.device(text(k, "cpe"));
            if (entry.isPresent()) {
                DeviceEntry e = entry.get();
                String raw = text(k, "firmware");
                Optional<String> version = e.firmwareVersion(raw);
                CveVerification.Field cpe = new CveVerification.Field(text(k, "cpe"), text(k, "cpeStatus"),
                        k.path("cpeConflict").asBoolean(false));
                CveVerification.Field fw = raw == null ? null
                        : new CveVerification.Field(raw, text(k, "firmwareStatus"), false);
                for (Match m : MATCHER.matchDevice(e, version.orElse(null),
                        p -> criteria.getOrDefault(p, List.of()))) {
                    CveVerification.Verdict v = CveVerification.ofDevice(m, cpe, e.exactHardware(), fw,
                            version.isPresent(), e.hardware().vendor() + ":" + e.hardware().product());
                    (v.confirmed() ? confirmed : toVerify).add(m.cveId());
                }
            }
            Set<String> expectedConfirmed = new TreeSet<>(strings(k.path("confirmed")));
            confirmed.stream().filter(c -> !expectedConfirmed.contains(c)).forEach(c -> falsePositives.add(name + ": " + c));
            assertThat(confirmed).as(name).isEqualTo(expectedConfirmed);
            assertThat(toVerify).as(name).isEqualTo(new TreeSet<>(strings(k.path("toVerify"))));
            for (String absent : strings(k.path("absent"))) {
                assertThat(confirmed).as(name).doesNotContain(absent);
                assertThat(toVerify).as(name).doesNotContain(absent);
            }
            confirmedTotal += confirmed.size();
        }
        assertThat(falsePositives).as("confirmed CVEs that are not expected").isEmpty();
        assertThat(confirmedTotal).as("the dataset exercises confirmed CVEs").isPositive();
    }

    @Test
    void releaseDictionaryAndVendorListAreValid() {
        CpeDictionary dictionary = new CpeDictionary(JSON);
        // hardware and firmware of the devices are downloaded by the NVD synchronization
        assertThat(dictionary.products()).contains(new CpeProduct("netgear", "r7000"),
                new CpeProduct("netgear", "r7000_firmware"));
        assertThat(dictionary.device("cpe:2.3:h:netgear:r7000:-:*:*:*:*:*:*:*")).get()
                .satisfies(e -> assertThat(e.exactHardware()).isTrue());
        assertThat(dictionary.device("cpe:2.3:h:d-link:dir-859:*:*:*:*:*:*:*:*")).get()
                .satisfies(e -> assertThat(e.exactHardware()).isFalse()); // alias: at most to verify
        assertThat(dictionary.device("cpe:2.3:h:netgear:r7000_extra:*:*:*:*:*:*:*:*")).isEmpty(); // whole name only
        assertThat(dictionary.device("cpe:2.3:h:netgear:*:*:*:*:*:*:*:*:*")).isEmpty(); // never the vendor alone
        VendorSupport vendors = new VendorSupport(JSON);
        assertThat(vendors.of("netgear")).get().satisfies(v -> assertThat(v.url()).startsWith("https://"));
        assertThat(vendors.ofCpe("cpe:2.3:o:tp-link:archer_ax21_firmware:*:*:*:*:*:*:*:*")).isPresent();
        assertThat(VendorSupport.allowed("http://www.netgear.com/", List.of("netgear.com"))).isFalse();
        assertThat(VendorSupport.allowed("https://netgear.com.evil.test/", List.of("netgear.com"))).isFalse();
        assertThat(VendorSupport.allowed("https://user@www.netgear.com/", List.of("netgear.com"))).isFalse();
    }

    @Test
    void andConfigurationsKeepTheirPlatforms() {
        String nvd = """
                {"configurations": [{"operator": "AND", "nodes": [
                  {"operator": "OR", "cpeMatch": [{"vulnerable": true,
                    "criteria": "cpe:2.3:o:mockvendor:mr100_firmware:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.4.0"}]},
                  {"operator": "OR", "cpeMatch": [{"vulnerable": false,
                    "criteria": "cpe:2.3:h:mockvendor:mr100:-:*:*:*:*:*:*:*"}]}]}]}""";
        JsonNode configurations = JSON.readTree(nvd).path("configurations");
        List<String> platforms = FeedParsers.platforms(configurations.get(0).path("nodes"));
        assertThat(platforms).containsExactly("mockvendor:mr100");
    }
}
