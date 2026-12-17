package com.shsc.control;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.shsc.control.ControlRepository.DeviceLink;

/**
 * States of the links between devices of the home and devices of Home Assistant after a scan
 * (ADR-086). Pure: the caller reads the evidence and applies the changes.
 * <ul>
 * <li>MAC one-to-one: VERIFIED at once (hardware address of both sides);</li>
 * <li>IP one-to-one (Home Assistant reports the address the scan saw on the device): PROBABLE,
 * whatever the number of scans; VERIFIED only when the user confirms it or a MAC of both sides
 * matches (an automatic IP link that an earlier rule verified goes back to PROBABLE, IP_ONLY);</li>
 * <li>name only: UNVERIFIED;</li>
 * <li>SUSPENDED when the address changes (IP_CHANGED), when the device of Home Assistant now
 * matches another device (REASSIGNED, e.g. DHCP), when the device now matches another device of
 * Home Assistant (CONTRADICTED), when the evidence becomes ambiguous (AMBIGUOUS) or disappears
 * while both sides are seen (MAC_NOT_SEEN, NAME_CHANGED). A suspended link becomes PROBABLE again
 * when a later scan finds a clean address (VERIFIED again only with a MAC or the user);</li>
 * <li>links of the user: VERIFIED (confirmed or corrected) stay as they are unless a scan
 * contradicts them; REVOKED pairs are never linked again automatically.</li>
 * </ul>
 * Without new evidence (device not seen by the scan) a link keeps its state.
 */
final class LinkPlanner {

    static final String VERIFIED = "VERIFIED";
    static final String PROBABLE = "PROBABLE";
    static final String UNVERIFIED = "UNVERIFIED";
    static final String SUSPENDED = "SUSPENDED";
    static final String REVOKED = "REVOKED";
    static final String AUTOMATIC = "AUTOMATIC";
    static final String USER = "USER";

    static final Set<String> ACTIVE = Set.of(VERIFIED, PROBABLE, UNVERIFIED);

    /** Evidence of the scan: kind MAC, IP or NAME; value the MAC or the IP (null for NAME). */
    record Evidence(UUID deviceId, String haId, String haName, String kind, String value) {
    }

    /**
     * A link to create (before null) or to update. action is the event to record, null when only
     * the last scan changes.
     */
    record Change(DeviceLink before, UUID deviceId, String haId, String haName, String kind, String source,
            String status, String reason, String evidence, boolean newOrigin, boolean verifiedNow, String action) {
    }

    private LinkPlanner() {
    }

    static List<Change> plan(List<DeviceLink> links, List<Evidence> auto, List<Evidence> byName,
            Set<UUID> seenDevices, Set<String> seenHa) {
        Map<String, DeviceLink> byPair = new HashMap<>();
        Set<String> revoked = new HashSet<>();
        for (DeviceLink l : links) {
            byPair.put(pair(l.deviceId(), l.haDeviceId()), l);
            if (REVOKED.equals(l.status())) {
                revoked.add(pair(l.deviceId(), l.haDeviceId()));
            }
        }
        Map<String, Evidence> pairs = new LinkedHashMap<>();
        for (Evidence e : auto) {
            if (!revoked.contains(pair(e.deviceId(), e.haId()))) {
                pairs.merge(pair(e.deviceId(), e.haId()), e, (a, b) -> "MAC".equals(a.kind()) ? a : b);
            }
        }
        Map<UUID, Set<String>> haOf = new HashMap<>();
        Map<String, Set<UUID>> devicesOf = new HashMap<>();
        for (Evidence e : pairs.values()) {
            haOf.computeIfAbsent(e.deviceId(), k -> new HashSet<>()).add(e.haId());
            devicesOf.computeIfAbsent(e.haId(), k -> new HashSet<>()).add(e.deviceId());
        }
        java.util.function.Predicate<Evidence> clean = e -> haOf.get(e.deviceId()).size() == 1
                && devicesOf.get(e.haId()).size() == 1;

        List<Change> out = new ArrayList<>();
        Set<String> handled = new HashSet<>();
        Set<UUID> lockedDevices = new HashSet<>();
        Set<String> lockedHa = new HashSet<>();

        // 1. links of the user: kept unless clean evidence ties one of the two sides elsewhere
        for (DeviceLink l : links) {
            if (!USER.equals(l.source()) || !VERIFIED.equals(l.status())) {
                continue;
            }
            handled.add(pair(l.deviceId(), l.haDeviceId()));
            boolean contradicted = pairs.values().stream().anyMatch(e -> clean.test(e)
                    && (e.deviceId().equals(l.deviceId()) != e.haId().equals(l.haDeviceId())));
            if (contradicted) {
                out.add(change(l, l.kind(), SUSPENDED, "CONTRADICTED", l.evidence(), false, false, "SUSPENDED"));
            } else {
                lockedDevices.add(l.deviceId());
                lockedHa.add(l.haDeviceId());
            }
        }

        // 2. automatic evidence of this scan
        for (Evidence e : pairs.values()) {
            String p = pair(e.deviceId(), e.haId());
            if (handled.contains(p) || lockedDevices.contains(e.deviceId()) || lockedHa.contains(e.haId())) {
                continue;
            }
            handled.add(p);
            DeviceLink l = byPair.get(p);
            if (!clean.test(e)) {
                if (l == null) {
                    out.add(create(e, SUSPENDED, "AMBIGUOUS", false, "CREATED"));
                } else if (ACTIVE.contains(l.status())) {
                    out.add(change(l, e.kind(), SUSPENDED, "AMBIGUOUS", e.value(), false, false, "SUSPENDED"));
                }
                continue;
            }
            if ("MAC".equals(e.kind())) {
                if (l == null) {
                    out.add(create(e, VERIFIED, null, true, "CREATED"));
                } else if (!VERIFIED.equals(l.status())) {
                    boolean restored = SUSPENDED.equals(l.status());
                    out.add(change(l, "MAC", VERIFIED, null, e.value(), restored, true,
                            restored ? "RESTORED" : "VERIFIED"));
                } else {
                    boolean same = "MAC".equals(l.kind()) && Objects.equals(l.evidence(), e.value());
                    out.add(change(l, "MAC", VERIFIED, null, e.value(), false, false, same ? null : "UPDATED"));
                }
                continue;
            }
            // IP
            if (l == null) {
                out.add(create(e, PROBABLE, null, false, "CREATED"));
                continue;
            }
            // an address alone is never verified automatically, however many scans repeat it: only
            // the user (confirmation) or a MAC of both sides makes the link VERIFIED
            boolean sameIp = "IP".equals(l.kind()) && Objects.equals(l.evidence(), e.value());
            switch (l.status()) {
                case VERIFIED -> {
                    if (sameIp) {
                        // automatic IP link verified by an earlier rule: back to probable
                        out.add(change(l, "IP", PROBABLE, "IP_ONLY", e.value(), false, false, "UPDATED"));
                    } else if ("IP".equals(l.kind())) {
                        out.add(change(l, "IP", SUSPENDED, "IP_CHANGED", e.value(), false, false, "SUSPENDED"));
                    } else {
                        // the MAC no longer matches: the address alone is only probable
                        out.add(change(l, "IP", PROBABLE, "MAC_NOT_SEEN", e.value(), true, false, "UPDATED"));
                    }
                }
                case PROBABLE -> {
                    if (!sameIp) {
                        out.add(change(l, "IP", SUSPENDED, "IP_CHANGED", e.value(), false, false, "SUSPENDED"));
                    } else {
                        out.add(change(l, "IP", PROBABLE, l.reason(), e.value(), false, false, null));
                    }
                }
                default -> // SUSPENDED or UNVERIFIED (name): new evidence, probable until the user confirms it
                    out.add(change(l, "IP", PROBABLE, null, e.value(), true, false, "RESTORED"));
            }
        }

        // 3. automatic links whose evidence this scan did not find
        for (DeviceLink l : links) {
            String p = pair(l.deviceId(), l.haDeviceId());
            if (handled.contains(p) || !AUTOMATIC.equals(l.source()) || !ACTIVE.contains(l.status())
                    || "NAME".equals(l.kind())) {
                continue;
            }
            handled.add(p);
            boolean haElsewhere = pairs.values().stream().anyMatch(e -> clean.test(e)
                    && e.haId().equals(l.haDeviceId()) && !e.deviceId().equals(l.deviceId()));
            boolean deviceElsewhere = pairs.values().stream().anyMatch(e -> clean.test(e)
                    && e.deviceId().equals(l.deviceId()) && !e.haId().equals(l.haDeviceId()));
            if (haElsewhere) {
                out.add(change(l, l.kind(), SUSPENDED, "REASSIGNED", l.evidence(), false, false, "SUSPENDED"));
            } else if (deviceElsewhere) {
                out.add(change(l, l.kind(), SUSPENDED, "CONTRADICTED", l.evidence(), false, false, "SUSPENDED"));
            } else if (seenDevices.contains(l.deviceId()) && seenHa.contains(l.haDeviceId())) {
                out.add(change(l, l.kind(), SUSPENDED, "IP".equals(l.kind()) ? "IP_CHANGED" : "MAC_NOT_SEEN",
                        l.evidence(), false, false, "SUSPENDED"));
            }
        }

        // 4. links by name: never verified
        for (Evidence e : byName) {
            String p = pair(e.deviceId(), e.haId());
            if (handled.contains(p) || revoked.contains(p) || lockedDevices.contains(e.deviceId())
                    || lockedHa.contains(e.haId())) {
                continue;
            }
            handled.add(p);
            DeviceLink l = byPair.get(p);
            if (l == null) {
                out.add(create(e, UNVERIFIED, null, false, "CREATED"));
            } else if (SUSPENDED.equals(l.status()) && "NAME".equals(l.kind())) {
                out.add(change(l, "NAME", UNVERIFIED, null, null, true, false, "RESTORED"));
            }
        }
        for (DeviceLink l : links) {
            String p = pair(l.deviceId(), l.haDeviceId());
            if (!handled.contains(p) && AUTOMATIC.equals(l.source()) && UNVERIFIED.equals(l.status())
                    && "NAME".equals(l.kind()) && seenDevices.contains(l.deviceId())) {
                handled.add(p);
                out.add(change(l, "NAME", SUSPENDED, "NAME_CHANGED", null, false, false, "SUSPENDED"));
            }
        }
        return out;
    }

    static String pair(UUID deviceId, String haId) {
        return deviceId + "|" + haId;
    }

    private static Change create(Evidence e, String status, String reason, boolean verified, String action) {
        return new Change(null, e.deviceId(), e.haId(), e.haName(), e.kind(), AUTOMATIC, status, reason, e.value(),
                true, verified, action);
    }

    private static Change change(DeviceLink l, String kind, String status, String reason, String evidence,
            boolean newOrigin, boolean verified, String action) {
        return new Change(l, l.deviceId(), l.haDeviceId(), l.haName(), kind, l.source(), status, reason, evidence,
                newOrigin, verified, action);
    }
}
