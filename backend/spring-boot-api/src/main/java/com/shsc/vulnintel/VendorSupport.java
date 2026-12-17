package com.shsc.vulnintel;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import tools.jackson.databind.json.JsonMapper;

/**
 * Curated support/security pages of the vendors (M21, docs/32-CVE.md §7), by NVD vendor name.
 * Validated at start: HTTPS only, and the host must be one of the vendor's own domains. No
 * external service is queried: a vendor without an entry gets the generic advice.
 */
@Component
public class VendorSupport {

    static final String RESOURCE = "vulnintel/vendor-support.json";

    record VendorFile(String vendor, String name, String url, List<String> domains) {
    }

    record SupportFile(String version, String description, List<VendorFile> vendors) {
    }

    public record Vendor(String vendor, String name, String url) {
    }

    private final String version;
    private final Map<String, Vendor> byVendor;

    @Autowired
    public VendorSupport(JsonMapper json) {
        this(load(json));
    }

    VendorSupport(SupportFile file) {
        if (file.version() == null || file.vendors() == null) {
            throw new IllegalStateException("vendor support list version missing");
        }
        Map<String, Vendor> out = new HashMap<>();
        for (VendorFile v : file.vendors()) {
            if (v.vendor() == null || !v.vendor().matches("[a-z0-9_.\\-]{1,64}") || v.name() == null
                    || v.name().isBlank() || v.domains() == null || v.domains().isEmpty()
                    || !allowed(v.url(), v.domains()) || out.containsKey(v.vendor())) {
                throw new IllegalStateException("invalid or duplicated vendor support entry: " + v.vendor());
            }
            out.put(v.vendor(), new Vendor(v.vendor(), v.name().strip(), v.url()));
        }
        this.version = file.version();
        this.byVendor = Map.copyOf(out);
    }

    /** HTTPS, no credentials, host = one of the domains or a sub-domain of it. */
    static boolean allowed(String url, List<String> domains) {
        if (url == null) {
            return false;
        }
        try {
            URI u = new URI(url);
            if (!"https".equals(u.getScheme()) || u.getHost() == null || u.getUserInfo() != null) {
                return false;
            }
            String host = u.getHost().toLowerCase(Locale.ROOT);
            return domains.stream().map(d -> d.toLowerCase(Locale.ROOT))
                    .anyMatch(d -> host.equals(d) || host.endsWith("." + d));
        } catch (java.net.URISyntaxException e) {
            return false;
        }
    }

    private static SupportFile load(JsonMapper json) {
        try (InputStream in = new ClassPathResource(RESOURCE).getInputStream()) {
            return json.readValue(in, SupportFile.class);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read " + RESOURCE, e);
        }
    }

    public String version() {
        return version;
    }

    public Optional<Vendor> of(String vendor) {
        return vendor == null ? Optional.empty() : Optional.ofNullable(byVendor.get(vendor.toLowerCase(Locale.ROOT)));
    }

    /** Vendor of a CPE 2.3 string ("cpe:2.3:o:tp-link:..." -> tp-link), when listed. */
    public Optional<Vendor> ofCpe(String cpe23) {
        return CpeDictionary.cpeProduct(cpe23).flatMap(p -> of(p.vendor()));
    }
}
