package com.shsc.findings;

import com.shsc.vulnintel.VulnerabilityMatcher.Match;

/**
 * Concrete remediation of a CVE (M21, docs/32-CVE.md §7), chosen deterministically:
 * <ol>
 * <li>UPDATE_FIRMWARE: the NVD range gives the first fixed version ("at least X" / "after X");</li>
 * <li>DISABLE_SERVICE: the CVE comes from a service on a port, no fixed version known;</li>
 * <li>ISOLATE_DEVICE: actively exploited (KEV) and no fixed version known;</li>
 * <li>CHECK_VENDOR: anything else (check the vendor's page for an update).</li>
 * </ol>
 * The texts are i18n keys findings.remediation.{TYPE}; the vendor link comes from
 * {@link com.shsc.vulnintel.VendorSupport}.
 */
public final class Remediation {

    public static final String UPDATE_FIRMWARE = "UPDATE_FIRMWARE";
    public static final String DISABLE_SERVICE = "DISABLE_SERVICE";
    public static final String ISOLATE_DEVICE = "ISOLATE_DEVICE";
    public static final String CHECK_VENDOR = "CHECK_VENDOR";

    private Remediation() {
    }

    public static String of(Match m, boolean servicePort) {
        if (m.fixedVersion() != null) {
            return UPDATE_FIRMWARE;
        }
        if (servicePort) {
            return DISABLE_SERVICE;
        }
        return m.kev() ? ISOLATE_DEVICE : CHECK_VENDOR;
    }
}
