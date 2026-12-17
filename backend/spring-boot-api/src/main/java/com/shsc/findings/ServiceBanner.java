package com.shsc.findings;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * What a service banner says about the build behind the version it declares (ADR-090,
 * docs/32-CVE.md §4). Distributions and device vendors fix CVEs in their packages (backports)
 * without changing the upstream version of the banner: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" is
 * patched for CVE-2024-6387 although 9.6p1 is in the vulnerable range. A banner never proves
 * the patch level, so a CVE read from it is never confirmed; this class only tells why.
 */
public final class ServiceBanner {

    /** Distribution or vendor build markers (SSH comments, HTTP Server comments, version suffixes). */
    private static final Pattern DISTRIBUTION = Pattern.compile("(?i)(?<![a-z])(ubuntu|debian|deb\\d+u\\d+|raspbian"
            + "|alpine|fedora|red ?hat|rhel|el\\d+(_\\d+)?|centos|rocky|almalinux|suse|sles|amzn\\d*|amazon"
            + "|gentoo|freebsd|netbsd|openbsd|dragonfly|openwrt|lede|dd-?wrt|synology|qnap|for_windows|win32"
            + "|windows|cygwin|hpn\\d*)(?![a-z])");

    /** A comparable version: major.minor at least, starting with a digit ("9.6p1", "2022.83"). */
    private static final Pattern COMPLETE_VERSION = Pattern.compile("\\d+\\.\\d+[\\w.+~\\-]*");

    private ServiceBanner() {
    }

    /** The full banner the agent read: SSH/Telnet/FTP... "banner", or the HTTP/RTSP "server" header. */
    public static String of(Map<String, Object> evidence) {
        if (evidence == null) {
            return null;
        }
        Object banner = evidence.get("banner");
        if (banner instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        Object server = evidence.get("server");
        return server instanceof String s && !s.isBlank() ? s.trim() : null;
    }

    /**
     * True when the banner shows a distribution or vendor build: a known marker, or (SSH) a
     * comment after the software version, which upstream OpenSSH/Dropbear never send (RFC 4253
     * §4.2) and packagers add.
     */
    public static boolean distributionBuild(String banner) {
        if (banner == null || banner.isBlank()) {
            return false;
        }
        String b = banner.trim();
        if (DISTRIBUTION.matcher(b).find()) {
            return true;
        }
        if (b.startsWith("SSH-")) {
            String[] parts = b.split("-", 3);
            return parts.length == 3 && parts[2].trim().indexOf(' ') > 0;
        }
        return false;
    }

    /** False for a missing, truncated ("9") or non-numeric ("for_Windows_8.1") version. */
    public static boolean completeVersion(String version) {
        return version != null && COMPLETE_VERSION.matcher(version.trim()).matches();
    }
}
