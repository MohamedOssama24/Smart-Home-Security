package com.shsc.control;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.shsc.control.ControlRepository.DeviceLink;
import com.shsc.control.LinkPlanner.Change;
import com.shsc.control.LinkPlanner.Evidence;

/** States of the links after each scan (ADR-086). [MOCK] devices and addresses only. */
class LinkPlannerTest {

    private static final UUID PHONE = UUID.randomUUID();
    private static final UUID OTHER = UUID.randomUUID();
    private static final UUID TABLET = UUID.randomUUID();
    private static final String HA_PHONE = "ha-mock-phone";
    private static final String HA_TABLET = "ha-mock-tablet";
    private static final UUID S1 = UUID.randomUUID();
    private static final UUID S2 = UUID.randomUUID();

    private static Evidence ip(UUID device, String ha, String ip) {
        return new Evidence(device, ha, "[MOCK] " + ha, "IP", ip);
    }

    private static Evidence mac(UUID device, String ha, String mac) {
        return new Evidence(device, ha, "[MOCK] " + ha, "MAC", mac);
    }

    private static DeviceLink link(UUID device, String ha, String kind, String source, String status,
            String evidence, UUID origin) {
        Instant now = Instant.now();
        return new DeviceLink(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), device, ha, "[MOCK] " + ha,
                kind, source, status, null, evidence, origin, origin, now, now, null);
    }

    private static List<Change> plan(List<DeviceLink> links, List<Evidence> auto, Set<UUID> seen, UUID scan) {
        return LinkPlanner.plan(links, auto, List.of(), seen, Set.of(HA_PHONE, HA_TABLET));
    }

    private static Change only(List<Change> changes, UUID device) {
        List<Change> of = changes.stream().filter(c -> c.deviceId().equals(device)).toList();
        assertThat(of).hasSize(1);
        return of.get(0);
    }

    /** Applies the changes like the service, to chain scans. */
    private static List<DeviceLink> apply(List<DeviceLink> links, List<Change> changes, UUID scan) {
        List<DeviceLink> out = new ArrayList<>(links);
        for (Change c : changes) {
            DeviceLink b = c.before();
            DeviceLink n = new DeviceLink(b == null ? UUID.randomUUID() : b.id(), null, null, c.deviceId(), c.haId(),
                    c.haName(), c.kind(), c.source(), c.status(), c.reason(), c.evidence(),
                    b == null || c.newOrigin() ? scan : b.originScanId(), scan, null, null, null);
            out.remove(b);
            out.add(n);
        }
        return out;
    }

    @Test
    void anAddressAloneStaysProbableAfterAnyNumberOfConsecutiveScans() {
        List<Change> first = plan(List.of(), List.of(ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE), S1);
        Change c = only(first, PHONE);
        assertThat(c.status()).isEqualTo("PROBABLE");
        assertThat(c.source()).isEqualTo("AUTOMATIC");
        assertThat(c.evidence()).isEqualTo("192.168.69.40");
        assertThat(c.action()).isEqualTo("CREATED");
        assertThat(c.verifiedNow()).isFalse();
        List<DeviceLink> links = apply(List.of(), first, S1);
        // the same pair at the same address in many later scans: never verified automatically
        for (int i = 0; i < 5; i++) {
            UUID scan = UUID.randomUUID();
            List<Change> again = plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE), scan);
            Change same = only(again, PHONE);
            assertThat(same.status()).isEqualTo("PROBABLE");
            assertThat(same.verifiedNow()).isFalse();
            assertThat(same.action()).isNull();
            links = apply(links, again, scan);
        }
        assertThat(links).allMatch(l -> "PROBABLE".equals(l.status()));
    }

    @Test
    void aMacOfBothSidesVerifiesAProbableAddressLink() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "PROBABLE", "192.168.69.40", S1));
        Change c = only(plan(links, List.of(mac(PHONE, HA_PHONE, "00:11:22:00:69:40"),
                ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE), S2), PHONE);
        assertThat(c.status()).isEqualTo("VERIFIED");
        assertThat(c.kind()).isEqualTo("MAC");
        assertThat(c.verifiedNow()).isTrue();
        assertThat(c.action()).isEqualTo("VERIFIED");
    }

    @Test
    void anAddressLinkVerifiedByTheEarlierRuleGoesBackToProbable() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "VERIFIED", "192.168.69.40", S1));
        Change c = only(plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE), S2), PHONE);
        assertThat(c.status()).isEqualTo("PROBABLE");
        assertThat(c.reason()).isEqualTo("IP_ONLY");
        assertThat(c.action()).isEqualTo("UPDATED");
        assertThat(c.verifiedNow()).isFalse();
    }

    @Test
    void aPhoneOfflineKeepsItsAddressAndStaysProbable() {
        // Home Assistant still reports the last address of the phone, but the scan does not see the phone
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "PROBABLE", "192.168.69.40", S1));
        assertThat(plan(links, List.of(), Set.of(), S2)).isEmpty();
        // back online at the same address: still probable
        Change back = only(plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE),
                UUID.randomUUID()), PHONE);
        assertThat(back.status()).isEqualTo("PROBABLE");
        assertThat(back.verifiedNow()).isFalse();
    }

    @Test
    void aMacIsVerifiedAtOnce() {
        Change c = only(plan(List.of(), List.of(mac(PHONE, HA_PHONE, "00:11:22:00:69:40")), Set.of(PHONE), S1),
                PHONE);
        assertThat(c.status()).isEqualTo("VERIFIED");
        assertThat(c.kind()).isEqualTo("MAC");
    }

    @Test
    void aChangedAddressSuspendsTheLinkThenItIsOnlyProbableAgain() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "PROBABLE", "192.168.69.40", S1));
        // both sides moved to .41: same pair, different address
        UUID s3 = UUID.randomUUID();
        List<Change> changed = plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.41")), Set.of(PHONE), s3);
        assertThat(only(changed, PHONE).status()).isEqualTo("SUSPENDED");
        assertThat(only(changed, PHONE).reason()).isEqualTo("IP_CHANGED");
        links = apply(links, changed, s3);
        UUID s4 = UUID.randomUUID();
        List<Change> restored = plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.41")), Set.of(PHONE), s4);
        assertThat(only(restored, PHONE).status()).isEqualTo("PROBABLE");
        assertThat(only(restored, PHONE).action()).isEqualTo("RESTORED");
        links = apply(links, restored, s4);
        assertThat(only(plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.41")), Set.of(PHONE), UUID.randomUUID()),
                PHONE).status()).isEqualTo("PROBABLE");
    }

    @Test
    void theDeviceSeenElsewhereWithoutEvidenceIsSuspendedNotSeenItKeepsItsState() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "PROBABLE", "192.168.69.40", S1));
        Change c = only(plan(links, List.of(), Set.of(PHONE), S2), PHONE);
        assertThat(c.status()).isEqualTo("SUSPENDED");
        assertThat(c.reason()).isEqualTo("IP_CHANGED");
        assertThat(plan(links, List.of(), Set.of(), S2)).isEmpty(); // offline: no new evidence
    }

    @Test
    void dhcpReassignmentSuspendsTheOldLinkAndTheNewDeviceIsOnlyProbable() {
        // the phone left (not seen), another device took its address, Home Assistant still reports it
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "AUTOMATIC", "PROBABLE", "192.168.69.40", S1));
        List<Change> changes = plan(links, List.of(ip(OTHER, HA_PHONE, "192.168.69.40")), Set.of(OTHER), S2);
        assertThat(only(changes, PHONE).status()).isEqualTo("SUSPENDED");
        assertThat(only(changes, PHONE).reason()).isEqualTo("REASSIGNED");
        assertThat(only(changes, OTHER).status()).isEqualTo("PROBABLE");
        assertThat(only(changes, OTHER).verifiedNow()).isFalse();
        // the next scans repeat the new pair: the other device stays probable, the phone suspended
        links = apply(links, changes, S2);
        UUID s3 = UUID.randomUUID();
        List<Change> later = plan(links, List.of(ip(OTHER, HA_PHONE, "192.168.69.40")), Set.of(OTHER), s3);
        assertThat(only(later, OTHER).status()).isEqualTo("PROBABLE");
        assertThat(later.stream().noneMatch(c -> c.deviceId().equals(PHONE))).isTrue();
    }

    @Test
    void ambiguousEvidenceIsKeptApartAndSuspendsVerifiedLinks() {
        List<Change> created = plan(List.of(), List.of(mac(PHONE, HA_PHONE, "00:11:22:00:69:40"),
                mac(OTHER, HA_PHONE, "00:11:22:00:69:41")), Set.of(PHONE, OTHER), S1);
        for (UUID d : List.of(PHONE, OTHER)) {
            assertThat(only(created, d).status()).isEqualTo("SUSPENDED");
            assertThat(only(created, d).reason()).isEqualTo("AMBIGUOUS");
        }
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "MAC", "AUTOMATIC", "VERIFIED", "00:11:22:00:69:40", S1));
        List<Change> later = plan(links, List.of(mac(PHONE, HA_PHONE, "00:11:22:00:69:40"),
                ip(PHONE, HA_TABLET, "192.168.69.42")), Set.of(PHONE), S2);
        assertThat(later).allMatch(c -> "SUSPENDED".equals(c.status()) && "AMBIGUOUS".equals(c.reason()));
    }

    @Test
    void aRevokedPairIsNeverLinkedAgainAutomatically() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "IP", "USER", "REVOKED", "192.168.69.40", S1));
        assertThat(plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.40"), mac(PHONE, HA_PHONE, "00:11:22:00:69:40")),
                Set.of(PHONE), S2)).isEmpty();
        assertThat(LinkPlanner.plan(links, List.of(), List.of(new Evidence(PHONE, HA_PHONE, "x", "NAME", null)),
                Set.of(PHONE), Set.of(HA_PHONE))).isEmpty();
    }

    @Test
    void aLinkOfTheUserStaysUnlessAScanContradictsIt() {
        List<DeviceLink> links = List.of(link(PHONE, HA_PHONE, "USER", "USER", "VERIFIED", null, null));
        assertThat(plan(links, List.of(), Set.of(PHONE), S2)).isEmpty();
        // evidence of the same pair, or ambiguous evidence, changes nothing
        assertThat(plan(links, List.of(ip(PHONE, HA_PHONE, "192.168.69.40")), Set.of(PHONE), S2)).isEmpty();
        // the device of Home Assistant clearly on another device: suspended, the other only probable
        List<Change> c = plan(links, List.of(ip(OTHER, HA_PHONE, "192.168.69.40")), Set.of(PHONE, OTHER), S2);
        assertThat(only(c, PHONE).status()).isEqualTo("SUSPENDED");
        assertThat(only(c, PHONE).reason()).isEqualTo("CONTRADICTED");
        assertThat(only(c, OTHER).status()).isEqualTo("PROBABLE");
    }

    @Test
    void linksByNameStayUnverifiedAndAreSuspendedWhenTheNameChanges() {
        List<Change> created = LinkPlanner.plan(List.of(), List.of(),
                List.of(new Evidence(TABLET, HA_TABLET, "[MOCK] Tablet", "NAME", null)), Set.of(TABLET),
                Set.of(HA_TABLET));
        assertThat(only(created, TABLET).status()).isEqualTo("UNVERIFIED");
        List<DeviceLink> links = List.of(link(TABLET, HA_TABLET, "NAME", "AUTOMATIC", "UNVERIFIED", null, S1));
        Change gone = only(plan(links, List.of(), Set.of(TABLET), S2), TABLET);
        assertThat(gone.status()).isEqualTo("SUSPENDED");
        assertThat(gone.reason()).isEqualTo("NAME_CHANGED");
        // an address then makes it probable, never verified at once
        assertThat(only(plan(links, List.of(ip(TABLET, HA_TABLET, "192.168.69.43")), Set.of(TABLET), S2), TABLET)
                .status()).isEqualTo("PROBABLE");
    }
}
