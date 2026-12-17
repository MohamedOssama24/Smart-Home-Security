package com.shsc.findings;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

/** ADR-090: distribution/vendor builds and incomplete versions in the banners (MOCK banners). */
class ServiceBannerTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5 | true",
        "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3   | true",
        "SSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u3 | true",
        "SSH-2.0-OpenSSH_9.6 FreeBSD-20240104     | true",
        "SSH-2.0-OpenSSH_for_Windows_8.1          | true",
        "SSH-2.0-OpenSSH_7.4p1-hpn14v12           | true",
        "SSH-2.0-OpenSSH_9.6p1 MOCK               | true", // any SSH comment: added by a packager
        "Apache/2.4.62 (Debian)                   | true",
        "nginx/1.18.0 (Ubuntu)                    | true",
        "Apache/2.4.37 (Red Hat Enterprise Linux) | true",
        "SSH-2.0-OpenSSH_9.7p1                    | false", // Alpine/upstream: no way to tell
        "SSH-2.0-dropbear_2022.83                 | false",
        "lighttpd/1.4.59                          | false",
        "Apache/2.4.62 (Unix)                     | false",
        "Microsoft-IIS/10.0                       | false",
        "model7-elevator/1.0                      | false",
    })
    void distributionBuilds(String banner, boolean distribution) {
        assertThat(ServiceBanner.distributionBuild(banner)).as(banner).isEqualTo(distribution);
    }

    @Test
    void completeVersions() {
        assertThat(ServiceBanner.completeVersion("9.6p1")).isTrue();
        assertThat(ServiceBanner.completeVersion("2022.83")).isTrue();
        assertThat(ServiceBanner.completeVersion("1.4.59")).isTrue();
        assertThat(ServiceBanner.completeVersion("9")).isFalse();
        assertThat(ServiceBanner.completeVersion("for_Windows_8.1")).isFalse();
        assertThat(ServiceBanner.completeVersion("")).isFalse();
        assertThat(ServiceBanner.completeVersion(null)).isFalse();
        assertThat(ServiceBanner.distributionBuild(null)).isFalse();
    }

    @Test
    void bannerComesFromTheEvidence() {
        assertThat(ServiceBanner.of(Map.of("banner", " SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5 ")))
                .isEqualTo("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5");
        assertThat(ServiceBanner.of(Map.of("server", "Apache/2.4.62 (Debian)", "status", 200)))
                .isEqualTo("Apache/2.4.62 (Debian)");
        assertThat(ServiceBanner.of(Map.of("status", 200))).isNull();
        assertThat(ServiceBanner.of(null)).isNull();
    }
}
