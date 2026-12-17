package com.shsc.vulnintel;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import tools.jackson.databind.json.JsonMapper;

/**
 * Curated map from a declared product (service name + product, e.g. ssh "OpenSSH") to its NVD
 * CPE {@code vendor:product} pairs (docs/19-SECURITY-ANALYSIS.md §3). The whole product name
 * must match: there is no fuzzy matching and no match on the vendor alone. Validated at start.
 */
@Component
public class CpeDictionary {

    static final String RESOURCE = "vulnintel/cpe-dictionary.json";
    private static final Pattern CPE_NAME = Pattern.compile("[a-z0-9_.\\-]{1,64}:[a-z0-9_.\\-]{1,64}");

    record EntryFile(String id, List<String> services, String product, List<String> cpes, String versionConfidence) {
    }

    /**
     * A device (M21): its NVD hardware CPE, other vendor:product names that identify the same
     * hardware (e.g. the CPE derived from the declared maker and model) and the CPE of its
     * firmware. versionPattern (optional): whole firmware string with one group, the version the
     * NVD uses (e.g. "V1.0.10 Build 20230101" -> "1.0.10").
     */
    record DeviceFile(String id, String hardware, List<String> aliases, List<String> firmware,
            String versionPattern) {
    }

    record DictionaryFile(String version, String description, List<EntryFile> entries, String devicesDescription,
            List<DeviceFile> devices) {

        DictionaryFile(String version, String description, List<EntryFile> entries) {
            this(version, description, entries, null, List.of());
        }
    }

    /**
     * Dictionary entry of a device. exactHardware: the device's CPE is the hardware CPE itself
     * (not an alias): only then a CVE can be confirmed.
     */
    public record DeviceEntry(String id, CpeProduct hardware, boolean exactHardware, List<CpeProduct> firmware,
            Pattern versionPattern) {

        /** Hardware first, then the firmware: what the matching reads. */
        public List<CpeProduct> cpes() {
            List<CpeProduct> out = new ArrayList<>(firmware);
            out.add(0, hardware);
            return out;
        }

        /**
         * Firmware version as the NVD writes it, or empty when it cannot be read reliably: the
         * entry's pattern, otherwise the value itself (a leading "v" is dropped) when comparable.
         */
        public Optional<String> firmwareVersion(String raw) {
            if (raw == null || raw.isBlank()) {
                return Optional.empty();
            }
            String v = raw.strip();
            if (versionPattern != null) {
                java.util.regex.Matcher m = versionPattern.matcher(v);
                if (m.matches() && Versions.comparable(m.group(1))) {
                    return Optional.of(m.group(1));
                }
            }
            if (v.length() > 1 && (v.charAt(0) == 'v' || v.charAt(0) == 'V') && Character.isDigit(v.charAt(1))) {
                v = v.substring(1);
            }
            return Versions.comparable(v) ? Optional.of(v) : Optional.empty();
        }
    }

    private record CompiledDevice(String id, CpeProduct hardware, Set<CpeProduct> aliases, List<CpeProduct> firmware,
            Pattern versionPattern) {
    }

    /** A CPE product: vendor and product as written in the NVD. */
    public record CpeProduct(String vendor, String product) {
        public String matchString() {
            return "cpe:2.3:*:" + vendor + ":" + product;
        }
    }

    /** Dictionary entry that matched a declared product. */
    public record Entry(String id, List<CpeProduct> cpes, String versionConfidence) {
    }

    private record Compiled(String id, Set<String> services, Pattern product, List<CpeProduct> cpes,
            String versionConfidence) {
    }

    private final String version;
    private final List<Compiled> entries;
    private final List<CompiledDevice> devices;

    @Autowired
    public CpeDictionary(JsonMapper json) {
        this(load(json));
    }

    CpeDictionary(DictionaryFile file) {
        if (file.version() == null || !file.version().matches("[0-9A-Za-z.\\-]{1,32}") || file.entries() == null) {
            throw new IllegalStateException("CPE dictionary version missing or invalid");
        }
        Set<String> ids = new HashSet<>();
        List<Compiled> out = new ArrayList<>();
        for (EntryFile e : file.entries()) {
            if (e.id() == null || !ids.add(e.id()) || e.services() == null || e.services().isEmpty()
                    || e.product() == null || e.product().isBlank() || e.cpes() == null || e.cpes().isEmpty()
                    || !List.of("HIGH", "MEDIUM").contains(e.versionConfidence())) {
                throw new IllegalStateException("invalid or duplicated CPE dictionary entry: " + e.id());
            }
            List<CpeProduct> cpes = new ArrayList<>();
            for (String cpe : e.cpes()) {
                if (!CPE_NAME.matcher(cpe).matches()) {
                    throw new IllegalStateException("invalid CPE vendor:product " + cpe);
                }
                String[] parts = cpe.split(":");
                cpes.add(new CpeProduct(parts[0], parts[1]));
            }
            out.add(new Compiled(e.id(), Set.copyOf(e.services()),
                    Pattern.compile(e.product(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE), List.copyOf(cpes),
                    e.versionConfidence()));
        }
        this.version = file.version();
        this.entries = List.copyOf(out);
        List<CompiledDevice> compiledDevices = new ArrayList<>();
        Set<CpeProduct> known = new HashSet<>();
        for (DeviceFile d : file.devices() == null ? List.<DeviceFile>of() : file.devices()) {
            if (d.id() == null || !ids.add(d.id()) || d.hardware() == null || d.firmware() == null
                    || d.firmware().isEmpty()) {
                throw new IllegalStateException("invalid or duplicated device entry of the CPE dictionary: " + d.id());
            }
            CpeProduct hardware = product(d.hardware());
            Set<CpeProduct> aliases = new HashSet<>();
            for (String alias : d.aliases() == null ? List.<String>of() : d.aliases()) {
                aliases.add(product(alias));
            }
            List<CpeProduct> firmware = d.firmware().stream().map(CpeDictionary::product).toList();
            // one device per hardware or alias: a device CPE never maps to two entries
            for (CpeProduct p : aliases) {
                if (!known.add(p)) {
                    throw new IllegalStateException("device CPE listed twice in the CPE dictionary: " + p);
                }
            }
            if (!known.add(hardware)) {
                throw new IllegalStateException("device CPE listed twice in the CPE dictionary: " + hardware);
            }
            Pattern pattern = null;
            if (d.versionPattern() != null) {
                pattern = Pattern.compile(d.versionPattern());
                if (pattern.matcher("").groupCount() != 1) {
                    throw new IllegalStateException("versionPattern needs exactly one group: " + d.id());
                }
            }
            compiledDevices.add(new CompiledDevice(d.id(), hardware, Set.copyOf(aliases), firmware, pattern));
        }
        this.devices = List.copyOf(compiledDevices);
    }

    private static CpeProduct product(String cpe) {
        if (cpe == null || !CPE_NAME.matcher(cpe).matches()) {
            throw new IllegalStateException("invalid CPE vendor:product " + cpe);
        }
        String[] parts = cpe.split(":");
        return new CpeProduct(parts[0], parts[1]);
    }

    private static DictionaryFile load(JsonMapper json) {
        try (InputStream in = new ClassPathResource(RESOURCE).getInputStream()) {
            return json.readValue(in, DictionaryFile.class);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + RESOURCE, e);
        }
    }

    public String version() {
        return version;
    }

    /** Entry of a product declared by a service, if the whole product name is in the dictionary. */
    public Optional<Entry> lookup(String service, String product) {
        if (service == null || product == null || product.isBlank()) {
            return Optional.empty();
        }
        String name = product.trim().toLowerCase(Locale.ROOT);
        return entries.stream()
                .filter(e -> e.services().contains(service) && e.product().matcher(name).matches())
                .findFirst().map(e -> new Entry(e.id(), e.cpes(), e.versionConfidence()));
    }

    /**
     * Device entry of a device CPE 2.3 ("cpe:2.3:h:vendor:product:..."): the whole vendor:product
     * must be the hardware CPE or one of its aliases; never a match on the vendor alone (M21).
     */
    public Optional<DeviceEntry> device(String deviceCpe) {
        Optional<CpeProduct> p = cpeProduct(deviceCpe);
        if (p.isEmpty()) {
            return Optional.empty();
        }
        CpeProduct ours = p.get();
        return devices.stream().filter(d -> d.hardware().equals(ours) || d.aliases().contains(ours)).findFirst()
                .map(d -> new DeviceEntry(d.id(), d.hardware(), d.hardware().equals(ours), d.firmware(),
                        d.versionPattern()));
    }

    /** vendor:product of a CPE 2.3 formatted string (hardware, OS/firmware or application). */
    public static Optional<CpeProduct> cpeProduct(String cpe23) {
        if (cpe23 == null || !cpe23.startsWith("cpe:2.3:")) {
            return Optional.empty();
        }
        String[] fields = cpe23.split(":", -1);
        if (fields.length != 13 || !List.of("a", "o", "h").contains(fields[2])) {
            return Optional.empty();
        }
        String name = fields[3].toLowerCase(Locale.ROOT) + ":" + fields[4].toLowerCase(Locale.ROOT);
        return CPE_NAME.matcher(name).matches() ? Optional.of(new CpeProduct(fields[3].toLowerCase(Locale.ROOT),
                fields[4].toLowerCase(Locale.ROOT))) : Optional.empty();
    }

    /** Every CPE product of the dictionary: what the NVD synchronization downloads. */
    public List<CpeProduct> products() {
        List<CpeProduct> out = new ArrayList<>(entries.stream().flatMap(e -> e.cpes().stream()).toList());
        devices.forEach(d -> out.addAll(new DeviceEntry(d.id(), d.hardware(), true, d.firmware(), null).cpes()));
        return out.stream().distinct().toList();
    }
}
