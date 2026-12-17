package com.shsc.findings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.shsc.devices.DeviceRepository;
import com.shsc.devices.DeviceRepository.Device;
import com.shsc.devices.DeviceRepository.Identification;
import com.shsc.findings.CveVerification.Verdict;
import com.shsc.findings.FindingRepository.DeviceObservation;
import com.shsc.findings.FindingRepository.DeviceVulnerability;
import com.shsc.findings.FindingRepository.Finding;
import com.shsc.findings.FindingRule.Confidence;
import com.shsc.findings.FindingRule.Detection;
import com.shsc.findings.FindingRule.DeviceView;
import com.shsc.findings.FindingRule.Mapping;
import com.shsc.findings.FindingRule.PortView;
import com.shsc.findings.FindingRule.Scope;
import com.shsc.findings.FindingRule.Severity;
import com.shsc.findings.FindingRule.Type;
import com.shsc.findings.VulnerabilityExclusionRepository.Exclusion;
import com.shsc.scans.PortRepository;
import com.shsc.scans.PortRepository.StoredPort;
import com.shsc.scans.ScanRepository.Scan;
import com.shsc.vulnintel.CpeDictionary;
import com.shsc.vulnintel.CpeDictionary.CpeProduct;
import com.shsc.vulnintel.CpeDictionary.DeviceEntry;
import com.shsc.vulnintel.CpeDictionary.Entry;
import com.shsc.vulnintel.VendorSupport;
import com.shsc.vulnintel.VulnerabilityMatcher;
import com.shsc.vulnintel.VulnerabilityMatcher.Match;
import com.shsc.vulnintel.VulnerabilityMatcher.Quality;
import com.shsc.vulnintel.VulnerabilityRepository;
import com.shsc.vulnintel.VulnerabilityRepository.StoredMatch;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * Security analysis of a completed scan (docs/19-SECURITY-ANALYSIS.md): runs in the
 * transaction that completes the scan, after the fingerprinting, on the devices the scan saw
 * (they all belong to the scan's authorized networks: out-of-scope results were already
 * dropped). For each device: CVE matching of the declared products and (M21) of the device
 * hardware/firmware, confirmed or to-verify classification, exclusions of single CVEs,
 * configuration rules, deduplication by fingerprint, evidence, and resolution of the findings no
 * longer detected on what the scan really covered.
 */
@Service
public class SecurityAnalyzer {

    private static final Logger LOG = LoggerFactory.getLogger(SecurityAnalyzer.class);
    static final String CVE_VERSION_RULE = "cve.version-match";
    static final String CVE_PRODUCT_RULE = "cve.product-only";
    /** M21: CVE of the device firmware/hardware (one finding per CVE) and the group without version. */
    static final String CVE_DEVICE_RULE = "cve.device-firmware";
    static final String CVE_DEVICE_PRODUCT_RULE = "cve.device-product-only";
    /** 2 (M21): to-verify type, remediation and verification reason. 3 (ADR-090): banner CVEs never confirmed. */
    static final int CVE_RULE_VERSION = 3;
    static final String SOURCE_SERVICE = "SERVICE";
    static final String SOURCE_DEVICE = "DEVICE";
    private static final int MAX_CVE_FINDINGS_PER_SERVICE = 100;
    private static final int MAX_PRODUCT_ONLY_ROWS = 200;
    private static final int MAX_EVIDENCE_CHARS = 4000;
    private static final int MAX_PARAMS_CHARS = 2000;
    private static final int MAX_LABEL = 64;

    public record Result(int devices, int detected, int created, int resolved) {
    }

    private final FindingRepository findings;
    private final DeviceRepository devices;
    private final PortRepository ports;
    private final VulnerabilityRepository vulnerabilities;
    private final VulnerabilityMatcher matcher;
    private final CpeDictionary dictionary;
    private final VendorSupport vendors;
    private final VulnerabilityExclusionService exclusionService;
    private final PortLists portLists;
    private final List<FindingRule> rules = FindingRules.all();
    private final JsonMapper json;

    public SecurityAnalyzer(FindingRepository findings, DeviceRepository devices, PortRepository ports,
            VulnerabilityRepository vulnerabilities, VulnerabilityMatcher matcher, CpeDictionary dictionary,
            VendorSupport vendors, VulnerabilityExclusionService exclusionService, PortLists portLists,
            JsonMapper json) {
        this.findings = findings;
        this.devices = devices;
        this.ports = ports;
        this.vulnerabilities = vulnerabilities;
        this.matcher = matcher;
        this.dictionary = dictionary;
        this.vendors = vendors;
        this.exclusionService = exclusionService;
        this.portLists = portLists;
        this.json = json;
    }

    /** CVE-based detection and the rows of device_vulnerabilities it links to its finding. */
    private record CveDetection(Detection detection, List<DeviceVulnerability> rows) {
    }

    /**
     * A CVE matched to the device before deduplication. port null: device hardware/firmware.
     * product: name shown in the texts; entryId: dictionary entry (stored as the row's product).
     */
    private record Candidate(String source, PortView port, Match match, Verdict verdict, String product,
            String version, String entryId, Map<String, Object> context) {

        boolean productOnly() {
            return match.quality() == Quality.PRODUCT_ONLY;
        }

        /** Strength of the match: confirmed, then a version match, then product only. */
        int rank() {
            return verdict.confirmed() ? 3 : productOnly() ? 1 : 2;
        }
    }

    /**
     * Active exclusions of the device during its analysis. A CVE matched again on the same version
     * by the same source stays excluded; on a different version its exclusion is revoked (after
     * the findings are stored) and the CVE counts again.
     */
    private static final class Exclusions {
        final Map<String, Exclusion> active;
        final Map<String, String> revoked = new LinkedHashMap<>();

        Exclusions(Map<String, Exclusion> active) {
            this.active = active;
        }

        boolean excluded(String cve, String source, String version) {
            Exclusion x = active.get(cve);
            if (x == null || revoked.containsKey(cve)) {
                return false;
            }
            if (!x.matchedSource().equals(source) || Objects.equals(x.matchedVersion(), version)) {
                return true;
            }
            revoked.put(cve, version);
            return false;
        }
    }

    public Result analyze(Scan scan, Instant now) {
        Map<UUID, Map<String, Map<String, Object>>> methodsByDevice = new LinkedHashMap<>();
        List<Map<String, Object>> igd = new ArrayList<>();
        boolean upnpCovered = true;
        for (DeviceObservation o : findings.observations(scan.id())) {
            Map<String, Object> details = o.detailsJson() == null ? Map.of() : parse(o.detailsJson());
            if (o.deviceId() != null) {
                methodsByDevice.computeIfAbsent(o.deviceId(), k -> new LinkedHashMap<>()).putIfAbsent(o.method(),
                        details);
            }
            if ("UPNP_IGD".equals(o.method())) {
                if (Boolean.TRUE.equals(details.get("controlRefused"))) {
                    upnpCovered = false; // the router's mappings could not be read: nothing to conclude
                } else {
                    igd.add(details);
                }
            }
        }
        Map<CpeProduct, List<StoredMatch>> criteria = new LinkedHashMap<>();
        int detected = 0;
        int created = 0;
        int resolved = 0;
        int analyzed = 0;
        for (Device device : devices.forHome(scan.homeId())) {
            if (!scan.id().equals(device.lastScanId())) {
                continue; // not seen by this scan: nothing to add, nothing to resolve
            }
            analyzed++;
            Map<String, Map<String, Object>> methods = methodsByDevice.getOrDefault(device.id(), Map.of());
            List<PortView> portViews = ports.ofDevice(device.id(), scan.id()).stream().map(this::view).toList();
            Exclusions excluded = new Exclusions(exclusionService.activeOf(device.id()));
            List<Candidate> candidates = new ArrayList<>();
            for (PortView p : portViews) {
                candidates.addAll(serviceCandidates(p, criteria));
            }
            candidates.addAll(deviceCandidates(device, criteria));
            List<CveDetection> cves = cveDetections(deduplicated(candidates), excluded);
            boolean kev = cves.stream().anyMatch(c -> Boolean.TRUE.equals(c.detection().evidence().get("knownExploited"))
                    || c.detection().params().get("kev") instanceof Integer n && n > 0);
            String category = device.manualCategory() != null ? device.manualCategory() : device.detectedCategory();
            DeviceView view = new DeviceView(device.id(), category, device.manualCategory() != null, portViews,
                    methods, mappingsTo(device, igd), kev);
            Map<String, Detection> all = new LinkedHashMap<>();
            Map<String, List<DeviceVulnerability>> rows = new LinkedHashMap<>();
            for (CveDetection c : cves) {
                String fp = fingerprint(device.id(), c.detection());
                all.putIfAbsent(fp, c.detection());
                rows.putIfAbsent(fp, c.rows());
            }
            for (FindingRule rule : rules) {
                for (Detection d : rule.evaluate(view)) {
                    all.putIfAbsent(fingerprint(device.id(), d), d);
                }
            }
            for (Map.Entry<String, Detection> e : all.entrySet()) {
                if (store(scan, device, e.getKey(), e.getValue(), rows.get(e.getKey()), now)) {
                    created++;
                }
                detected++;
            }
            applyExclusions(excluded, cves, now);
            Map<String, Object> summary = methods.get("PORTSCAN");
            for (Finding f : findings.active(device.id())) {
                if (all.containsKey(f.fingerprint())) {
                    continue;
                }
                if (covered(scan, f, summary, upnpCovered)) {
                    findings.resolve(f.id(), scan.id(), now);
                    resolved++;
                }
            }
        }
        LOG.info("Security analysis of scan {}: {} devices, {} findings detected ({} new), {} resolved", scan.id(),
                analyzed, detected, created, resolved);
        return new Result(analyzed, detected, created, resolved);
    }

    /** Inserts or updates the finding and adds this scan's evidence; true when created. */
    private boolean store(Scan scan, Device device, String fp, Detection d, List<DeviceVulnerability> cveRows,
            Instant now) {
        FindingRepository.Detected values = new FindingRepository.Detected(d.ruleId(), d.ruleVersion(), d.titleKey(),
                d.recommendationKey(), limited(d.params(), MAX_PARAMS_CHARS), d.severity().name(), d.type().name(),
                d.confidence().name(), d.source(), d.protocol(), d.port(), d.cveId());
        Optional<Finding> existing = findings.lockByFingerprint(device.id(), fp);
        UUID id;
        if (existing.isPresent()) {
            id = existing.get().id();
            findings.redetected(id, values, scan.id(), now);
        } else {
            id = findings.insert(scan.tenantId(), scan.homeId(), device.id(), fp, values, scan.id(), now);
        }
        findings.addEvidence(scan.tenantId(), id, scan.id(), d.source(), limited(d.evidence(), MAX_EVIDENCE_CHARS),
                now);
        if (cveRows != null) {
            findings.replaceVulnerabilities(scan.tenantId(), device.id(), id, scan.id(), cveRows);
        }
        return existing.isEmpty();
    }

    /**
     * After the findings are stored: exclusions whose CVE was matched on another version are
     * revoked; the others are applied again to the findings of their CVE (a resolved finding
     * detected again stays dismissed).
     */
    private void applyExclusions(Exclusions excluded, List<CveDetection> cves, Instant now) {
        if (excluded.active.isEmpty()) {
            return;
        }
        Set<String> matched = new HashSet<>();
        for (CveDetection c : cves) {
            c.rows().forEach(r -> matched.add(r.cveId()));
        }
        for (Exclusion x : excluded.active.values()) {
            if (excluded.revoked.containsKey(x.cveId())) {
                exclusionService.onMatchedAgain(x, excluded.revoked.get(x.cveId()), now);
            } else if (matched.contains(x.cveId())) {
                exclusionService.onMatchedAgain(x, x.matchedVersion(), now);
            }
        }
    }

    /**
     * Whether the scan looked at what the finding is about: the device was seen (DEVICE), the
     * router's UPnP data was readable (UPNP), the port was in this scan's list and the port scan
     * of the device was not interrupted (PORT).
     */
    boolean covered(Scan scan, Finding f, Map<String, Object> portSummary, boolean upnpCovered) {
        return switch (scope(f)) {
            case DEVICE -> true;
            case UPNP -> upnpCovered;
            case PORT -> f.port() != null && f.protocol() != null && portSummary != null
                    && !Boolean.TRUE.equals(portSummary.get("paused"))
                    && portLists.version().equals(portSummary.get("listVersion"))
                    && scan.profile().equals(portSummary.get("profile"))
                    && portLists.contains(scan.profile(), f.protocol(), f.port());
        };
    }

    static Scope scope(Finding f) {
        if (f.ruleId().startsWith("upnp.")) {
            return Scope.UPNP;
        }
        return f.port() == null ? Scope.DEVICE : Scope.PORT;
    }

    // --- CVE candidates -------------------------------------------------------------------

    /** CVEs of the product a service declares (M10 rules, ADR-089 classification). */
    private List<Candidate> serviceCandidates(PortView p, Map<CpeProduct, List<StoredMatch>> cache) {
        if (p.service() == null || p.product() == null) {
            return List.of();
        }
        Optional<Entry> entry = dictionary.lookup(p.service(), p.product());
        if (entry.isEmpty()) {
            return List.of(); // product not in the curated dictionary: no CVE, never a vendor-only match
        }
        Entry e = entry.get();
        List<Match> matches = matcher.match(e, p.version(), criteria(cache));
        String banner = ServiceBanner.of(p.evidence()); // full banner, distribution suffix included (ADR-090)
        Map<String, Object> context = FindingRule.map("product", p.product(), "version", p.version(), "service",
                p.service(), "banner", banner, "dictionaryEntry", e.id(), "dictionaryVersion", dictionary.version(),
                "source", SOURCE_SERVICE);
        List<Candidate> out = new ArrayList<>();
        for (Match m : matches) {
            out.add(new Candidate(SOURCE_SERVICE, p, m, CveVerification.ofService(m, e.versionConfidence(),
                    p.serviceStatus(), p.version(), banner), p.product(), p.version(), e.id(), context));
        }
        return out;
    }

    /**
     * CVEs of the device hardware/firmware (M21): the device CPE (M20 field CPE) must be a device
     * of the dictionary as a whole vendor:product; the firmware version is the M20 field FIRMWARE
     * read as the NVD writes it. Nothing without a CPE in the dictionary: never a vendor-only match.
     */
    private List<Candidate> deviceCandidates(Device device, Map<CpeProduct, List<StoredMatch>> cache) {
        Map<String, Identification> ids = new HashMap<>();
        for (Identification i : devices.identifications(device.id())) {
            ids.put(i.field(), i);
        }
        Identification cpe = ids.get("CPE");
        if (cpe == null || cpe.value() == null) {
            return List.of();
        }
        Optional<DeviceEntry> entry = dictionary.device(cpe.value());
        if (entry.isEmpty()) {
            return List.of();
        }
        DeviceEntry e = entry.get();
        Identification firmware = ids.get("FIRMWARE");
        Optional<String> version = e.firmwareVersion(firmware == null ? null : firmware.value());
        String hardware = e.hardware().vendor() + ":" + e.hardware().product();
        List<Match> matches = matcher.matchDevice(e, version.orElse(null), criteria(cache));
        CveVerification.Field cpeField = new CveVerification.Field(cpe.value(), cpe.status(), cpe.conflict());
        CveVerification.Field firmwareField = firmware == null || firmware.value() == null ? null
                : new CveVerification.Field(firmware.value(), firmware.status(), firmware.conflict());
        Map<String, Object> context = FindingRule.map("deviceCpe", cpe.value(), "cpeStatus", cpe.status(),
                "cpeConflict", cpe.conflict() ? true : null, "exactHardware", e.exactHardware(),
                "firmware", firmware == null ? null : limit(firmware.value(), MAX_LABEL),
                "firmwareStatus", firmware == null ? null : firmware.status(),
                "firmwareConflict", firmware != null && firmware.conflict() ? true : null,
                "firmwareVersion", version.orElse(null), "dictionaryEntry", e.id(),
                "dictionaryVersion", dictionary.version(), "source", SOURCE_DEVICE);
        String label = deviceLabel(device, e);
        List<Candidate> out = new ArrayList<>();
        for (Match m : matches) {
            Verdict v = CveVerification.ofDevice(m, cpeField, e.exactHardware(), firmwareField, version.isPresent(),
                    hardware);
            out.add(new Candidate(SOURCE_DEVICE, null, m, v, label, version.orElse(null), e.id(), context));
        }
        return out;
    }

    private VulnerabilityMatcher.Criteria criteria(Map<CpeProduct, List<StoredMatch>> cache) {
        return product -> cache.computeIfAbsent(product, k -> vulnerabilities.matchesOf(k.vendor(), k.product()));
    }

    /** Maker and model as M20 shows them, otherwise the hardware CPE of the dictionary. */
    private static String deviceLabel(Device device, DeviceEntry e) {
        String label = String.join(" ", java.util.stream.Stream.of(device.manufacturer(), device.model())
                .filter(s -> s != null && !s.isBlank()).map(String::strip).toList());
        return limit(label.isEmpty() ? e.hardware().vendor() + " " + e.hardware().product() : label, MAX_LABEL);
    }

    /**
     * One problem per device and CVE across sources (ADR-089): the strongest match wins (confirmed,
     * then a version match, then product only); at equal strength the service banner (M10) wins,
     * so the existing findings do not change. A service CVE seen on several ports keeps one
     * finding per port, as in M10.
     */
    private static List<Candidate> deduplicated(List<Candidate> candidates) {
        Map<String, Candidate> best = new HashMap<>();
        for (Candidate c : candidates) {
            best.merge(c.match().cveId(), c, (a, b) -> b.rank() > a.rank()
                    || b.rank() == a.rank() && SOURCE_SERVICE.equals(b.source()) && !SOURCE_SERVICE.equals(a.source())
                            ? b : a);
        }
        return candidates.stream().filter(c -> best.get(c.match().cveId()).source().equals(c.source())).toList();
    }

    // --- CVE detections -------------------------------------------------------------------

    private List<CveDetection> cveDetections(List<Candidate> candidates, Exclusions excluded) {
        List<CveDetection> out = new ArrayList<>();
        // grouping key: the port of a service, or the device
        Map<String, List<Candidate>> byPlace = new LinkedHashMap<>();
        for (Candidate c : candidates) {
            String place = c.port() == null ? SOURCE_DEVICE : c.port().protocol() + "/" + c.port().port();
            byPlace.computeIfAbsent(place, k -> new ArrayList<>()).add(c);
        }
        for (List<Candidate> place : byPlace.values()) {
            List<Candidate> versioned = place.stream().filter(c -> !c.productOnly())
                    .sorted(Comparator.comparing((Candidate c) -> severity(c.match()).ordinal()).reversed()
                            .thenComparing(c -> c.match().cveId()))
                    .limit(MAX_CVE_FINDINGS_PER_SERVICE).toList();
            for (Candidate c : versioned) {
                // an excluded CVE keeps its finding (dismissed by the exclusion), unless its version changed
                excluded.excluded(c.match().cveId(), c.source(), c.version());
                out.add(single(c));
            }
            List<Candidate> productOnly = place.stream().filter(Candidate::productOnly)
                    .filter(c -> !excluded.excluded(c.match().cveId(), c.source(), c.version()))
                    .sorted(Comparator.comparing(c -> c.match().cveId())).toList();
            if (!productOnly.isEmpty()) {
                out.add(grouped(productOnly));
            }
        }
        return out;
    }

    private CveDetection single(Candidate c) {
        Match m = c.match();
        boolean device = c.port() == null;
        boolean confirmed = c.verdict().confirmed();
        Confidence confidence = confirmed ? Confidence.HIGH : m.requiresPlatform() ? Confidence.LOW
                : Confidence.MEDIUM;
        String vendor = vendors.ofCpe(m.cpe23()).map(VendorSupport.Vendor::vendor).orElse(null);
        Map<String, Object> params = FindingRule.map("cve", m.cveId(), "product", c.product(), "version",
                c.version(), "cvss", m.cvssScore() == null ? null : m.cvssScore().toPlainString(),
                "kev", m.kev() ? 1 : null, "verificationReason", c.verdict().reason(),
                "remediation", Remediation.of(m, !device), "fixedVersion", m.fixedVersion(),
                "fixedAfter", m.fixedVersion() != null && m.fixedInclusive() ? true : null, "vendor", vendor,
                "cwe", m.cwe(), "port", device ? null : c.port().port());
        Map<String, Object> evidence = new LinkedHashMap<>(c.context());
        evidence.putAll(FindingRule.map("matchQuality", m.quality().name(), "cpe", m.cpe23(),
                "requiresPlatform", m.requiresPlatform(), "platforms", m.platforms().isEmpty() ? null : m.platforms(),
                "knownExploited", m.kev() ? true : null, "disputed", m.disputed() ? true : null,
                "verification", c.verdict().verification(), "verificationReason", c.verdict().reason()));
        Detection d = new Detection(device ? CVE_DEVICE_RULE : CVE_VERSION_RULE, CVE_RULE_VERSION,
                device ? Scope.DEVICE : Scope.PORT, device ? null : c.port().protocol(),
                device ? null : c.port().port(), null, m.cveId(), severity(m),
                confirmed ? Type.CONFIRMED_VULNERABILITY : Type.VULNERABILITY_TO_VERIFY, confidence, "CVE_MATCH",
                params, evidence);
        return new CveDetection(d, List.of(row(c)));
    }

    /** CVEs known for the product without a usable version: one finding to verify for all of them. */
    private CveDetection grouped(List<Candidate> group) {
        Candidate first = group.get(0);
        boolean device = first.port() == null;
        long kev = group.stream().filter(c -> c.match().kev()).count();
        Map<String, Object> params = FindingRule.map("product", first.product(), "version", first.version(),
                "cves", group.size(), "kev", kev > 0 ? (int) kev : null,
                "verificationReason", first.verdict().reason());
        Map<String, Object> evidence = new LinkedHashMap<>(first.context());
        evidence.putAll(FindingRule.map("matchQuality", Quality.PRODUCT_ONLY.name(), "cves", group.size(),
                "verification", CveVerification.TO_VERIFY, "verificationReason", first.verdict().reason()));
        Detection d = new Detection(device ? CVE_DEVICE_PRODUCT_RULE : CVE_PRODUCT_RULE, CVE_RULE_VERSION,
                device ? Scope.DEVICE : Scope.PORT, device ? null : first.port().protocol(),
                device ? null : first.port().port(), first.entryId(), null, kev > 0 ? Severity.MEDIUM : Severity.LOW,
                Type.VULNERABILITY_TO_VERIFY, Confidence.LOW, "CVE_MATCH", params, evidence);
        return new CveDetection(d, group.stream().limit(MAX_PRODUCT_ONLY_ROWS).map(SecurityAnalyzer::row).toList());
    }

    private static DeviceVulnerability row(Candidate c) {
        return new DeviceVulnerability(c.match().cveId(), c.match().quality().name(), c.match().cpe23(), c.entryId(),
                c.version() == null ? null : limit(c.version(), 64), c.source(), c.verdict().verification(),
                c.verdict().reason());
    }

    /** CVSS severity (LOW when the NVD gives none), one level higher for a known exploited CVE. */
    static Severity severity(Match m) {
        Severity base = switch (m.severity() == null ? "" : m.severity()) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "MEDIUM" -> Severity.MEDIUM;
            case "NONE" -> Severity.INFORMATIONAL;
            default -> Severity.LOW;
        };
        return m.kev() ? base.raised() : base;
    }

    // --- helpers --------------------------------------------------------------------------

    private PortView view(StoredPort p) {
        PortRepository.Service s = p.service();
        if (s == null) {
            return new PortView(p.protocol(), p.port(), null, null, null, null, null, null);
        }
        return new PortView(p.protocol(), p.port(), s.name(), s.product(), s.version(), s.status(),
                s.evidenceJson() == null ? null : parse(s.evidenceJson()),
                s.tlsJson() == null ? null : parse(s.tlsJson()));
    }

    /** Enabled mappings of the router(s) whose internal client is one of the device's addresses. */
    private static List<Mapping> mappingsTo(Device device, List<Map<String, Object>> igd) {
        Set<String> addresses = Set.copyOf(device.addresses());
        List<Mapping> out = new ArrayList<>();
        for (Map<String, Object> details : igd) {
            if (!(details.get("portMappings") instanceof List<?> list)) {
                continue;
            }
            for (Object item : list) {
                if (item instanceof Map<?, ?> m && Boolean.TRUE.equals(m.get("enabled"))
                        && m.get("internalClient") instanceof String client && addresses.contains(client)
                        && m.get("externalPort") instanceof Number external && external.intValue() > 0
                        && external.intValue() <= 65535) {
                    String protocol = String.valueOf(m.get("protocol")).toUpperCase(java.util.Locale.ROOT);
                    Integer internal = m.get("internalPort") instanceof Number n ? n.intValue() : null;
                    out.add(new Mapping(protocol.equals("UDP") ? "UDP" : "TCP", external.intValue(), internal,
                            m.get("description") instanceof String d ? d : null));
                }
            }
        }
        return out;
    }

    static String fingerprint(UUID deviceId, Detection d) {
        String key = String.join("|", deviceId.toString(), d.ruleId(), String.valueOf(d.protocol()),
                String.valueOf(d.port()), String.valueOf(d.cveId()), String.valueOf(d.key()));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(key.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String limit(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }

    private String limited(Map<String, Object> values, int max) {
        String text = json.writeValueAsString(values);
        return text.getBytes(StandardCharsets.UTF_8).length <= max ? text : "{\"truncated\":true}";
    }

    private Map<String, Object> parse(String text) {
        return json.readValue(text, new TypeReference<Map<String, Object>>() {
        });
    }
}
