package com.shsc.findings;

import com.shsc.vulnintel.VulnerabilityMatcher;
import com.shsc.vulnintel.VulnerabilityMatcher.Match;
import com.shsc.vulnintel.VulnerabilityMatcher.Quality;

/**
 * Confirmed or to-verify (M21, ADR-089 and ADR-090, docs/32-CVE.md §4). A CVE is CONFIRMED only
 * for the device hardware/firmware, when the product identity and the version are verified, the
 * match is an exact version or a version range with comparable bounds, the platform (NVD AND
 * configuration) is the device's own, and the CVE is not disputed. A CVE of a service banner is
 * never confirmed (ADR-090: backported fixes). Anything else is TO_VERIFY with the first reason that prevents the confirmation:
 * shown apart and with weight 0 in the risk score.
 */
public final class CveVerification {

    public static final String CONFIRMED = "CONFIRMED";
    public static final String TO_VERIFY = "TO_VERIFY";

    /** Reasons, in the order they are checked. */
    public static final String CPE_CONFLICT = "CPE_CONFLICT";
    public static final String CPE_PROBABLE = "CPE_PROBABLE";
    public static final String CPE_ALIAS = "CPE_ALIAS";
    public static final String FIRMWARE_UNKNOWN = "FIRMWARE_UNKNOWN";
    public static final String FIRMWARE_CONFLICT = "FIRMWARE_CONFLICT";
    public static final String FIRMWARE_PROBABLE = "FIRMWARE_PROBABLE";
    public static final String VERSION_UNPARSABLE = "VERSION_UNPARSABLE";
    public static final String SERVICE_UNCONFIRMED = "SERVICE_UNCONFIRMED";
    /** ADR-090: banner version without major.minor, or not numeric. */
    public static final String VERSION_INCOMPLETE = "VERSION_INCOMPLETE";
    /** ADR-090: the banner shows a distribution/vendor build, fixes are likely backported. */
    public static final String SERVICE_DISTRO_BUILD = "SERVICE_DISTRO_BUILD";
    /** ADR-090: the version comes only from the banner, the patch level cannot be verified. */
    public static final String SERVICE_BANNER_ONLY = "SERVICE_BANNER_ONLY";
    public static final String VERSION_NOT_RELIABLE = "VERSION_NOT_RELIABLE";
    public static final String PRODUCT_ONLY = "PRODUCT_ONLY";
    public static final String PLATFORM_UNKNOWN = "PLATFORM_UNKNOWN";
    public static final String DISPUTED = "DISPUTED";

    /** reason: null when confirmed. */
    public record Verdict(boolean confirmed, String reason) {

        public String verification() {
            return confirmed ? CONFIRMED : TO_VERIFY;
        }

        static Verdict toVerify(String reason) {
            return new Verdict(false, reason);
        }
    }

    private static final Verdict YES = new Verdict(true, null);

    /** What M20 knows of one identity field of the device. */
    public record Field(String value, String status, boolean conflict) {

        boolean verified() {
            return "VERIFIED".equals(status);
        }
    }

    private CveVerification() {
    }

    /**
     * CVE of a service banner: never confirmed (ADR-090). A banner declares the upstream
     * version, not the patch level: distributions and vendors backport fixes without changing
     * it, also without saying so in the banner (Alpine, RHEL). The reason is the most useful one
     * for the user: incomplete version, distribution build, header, platform, disputed, and
     * otherwise "version read only from the banner".
     */
    public static Verdict ofService(Match m, String dictionaryVersionConfidence, String serviceStatus,
            String version, String banner) {
        if (m.quality() == Quality.PRODUCT_ONLY) {
            return Verdict.toVerify(PRODUCT_ONLY);
        }
        if (!"CONFIRMED".equals(serviceStatus)) {
            return Verdict.toVerify(SERVICE_UNCONFIRMED);
        }
        if (!ServiceBanner.completeVersion(version)) {
            return Verdict.toVerify(VERSION_INCOMPLETE);
        }
        if (ServiceBanner.distributionBuild(banner) || ServiceBanner.distributionBuild(version)) {
            return Verdict.toVerify(SERVICE_DISTRO_BUILD);
        }
        if (!"HIGH".equals(dictionaryVersionConfidence)) {
            return Verdict.toVerify(VERSION_NOT_RELIABLE);
        }
        if (m.requiresPlatform()) {
            return Verdict.toVerify(PLATFORM_UNKNOWN); // the platform of a service is never known
        }
        if (m.disputed()) {
            return Verdict.toVerify(DISPUTED);
        }
        return Verdict.toVerify(SERVICE_BANNER_ONLY);
    }

    /**
     * CVE of the device hardware/firmware (M21): the CPE must be VERIFIED (in practice confirmed
     * by the user: a CPE derived from maker and model is always PROBABLE, ADR-076) and be the
     * hardware CPE of the dictionary itself; the firmware VERIFIED (declared by the device or
     * confirmed) and readable as the NVD version.
     */
    public static Verdict ofDevice(Match m, Field cpe, boolean exactHardware, Field firmware,
            boolean firmwareReadable, String hardware) {
        if (cpe.conflict()) {
            return Verdict.toVerify(CPE_CONFLICT);
        }
        if (!cpe.verified()) {
            return Verdict.toVerify(CPE_PROBABLE);
        }
        if (!exactHardware) {
            return Verdict.toVerify(CPE_ALIAS);
        }
        if (firmware == null || firmware.value() == null) {
            return Verdict.toVerify(FIRMWARE_UNKNOWN);
        }
        if (firmware.conflict()) {
            return Verdict.toVerify(FIRMWARE_CONFLICT);
        }
        if (!firmware.verified()) {
            return Verdict.toVerify(FIRMWARE_PROBABLE);
        }
        if (!firmwareReadable) {
            return Verdict.toVerify(VERSION_UNPARSABLE);
        }
        if (m.quality() == Quality.PRODUCT_ONLY) {
            return Verdict.toVerify(PRODUCT_ONLY);
        }
        if (m.requiresPlatform() && !VulnerabilityMatcher.platformMatched(m, hardware)
                && !m.cpe23().startsWith("cpe:2.3:h:" + hardware + ":")) {
            return Verdict.toVerify(PLATFORM_UNKNOWN);
        }
        return m.disputed() ? Verdict.toVerify(DISPUTED) : YES;
    }
}
