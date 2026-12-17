package com.shsc.control;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.shsc.audit.AuditAction;
import com.shsc.audit.AuditEvent;
import com.shsc.audit.AuditLog;
import com.shsc.control.ControlRepository.DeviceLink;
import com.shsc.control.ControlRepository.HaDevice;
import com.shsc.control.ControlRepository.Link;
import com.shsc.control.ControlRepository.LinkEvent;
import com.shsc.control.LinkPlanner.Change;
import com.shsc.control.LinkPlanner.Evidence;
import com.shsc.devices.DeviceRepository;
import com.shsc.devices.DeviceRepository.Device;
import com.shsc.homes.HomeRepository;
import com.shsc.identity.access.AccessPolicy;
import com.shsc.identity.access.AuthenticatedUser;
import com.shsc.identity.access.Permissions;
import com.shsc.scans.ScanRepository.Scan;
import com.shsc.shared.web.ApiException;
import com.shsc.shared.web.ClientInfo;

/**
 * Links between the devices of the home and the devices of Home Assistant, kept across scans
 * with source, origin scan, dates and state (ADR-086).
 * <ul>
 * <li>automatic: at the end of every scan that read Home Assistant ({@link LinkPlanner});</li>
 * <li>by the user, optional ({@code device:classify}): confirm a link, revoke it (never restored
 * automatically) or correct it (link the device to another device of Home Assistant). Every
 * change is an event of the link and an audit record.</li>
 * </ul>
 */
@Service
public class DeviceLinkService {

    public record HaChoice(String haDeviceId, String name) {
    }

    public record Links(List<DeviceLink> links, List<HaChoice> homeAssistantDevices) {
    }

    private final ControlRepository control;
    private final DeviceRepository devices;
    private final HomeRepository homes;
    private final AccessPolicy access;
    private final AuditLog audit;
    private final Clock clock;

    public DeviceLinkService(ControlRepository control, DeviceRepository devices, HomeRepository homes,
            AccessPolicy access, AuditLog audit, Clock clock) {
        this.control = control;
        this.devices = devices;
        this.homes = homes;
        this.access = access;
        this.audit = audit;
        this.clock = clock;
    }

    /** Called at the end of a completed scan, in its transaction; nothing when it did not read Home Assistant. */
    public void reconcile(Scan scan, Instant now) {
        if (!control.readHomeAssistant(scan.id())) {
            return;
        }
        List<HaDevice> ha = control.haDevices(scan.id());
        List<Device> all = devices.forHome(scan.homeId());
        List<Evidence> auto = new ArrayList<>();
        for (Link l : control.links(scan.homeId(), scan.id())) {
            HaDevice h = l.position() >= 0 && l.position() < ha.size() ? ha.get(l.position()) : null;
            if (h != null && h.key() != null) {
                auto.add(new Evidence(l.deviceId(), h.key(), h.name(), l.kind(), l.value()));
            }
        }
        List<DeviceLink> links = control.deviceLinks(scan.homeId());
        // a link by name only for devices without evidence and without a link of another kind
        Set<UUID> excluded = new HashSet<>();
        auto.forEach(e -> excluded.add(e.deviceId()));
        links.stream().filter(l -> !"NAME".equals(l.kind()) && !LinkPlanner.REVOKED.equals(l.status()))
                .forEach(l -> excluded.add(l.deviceId()));
        List<Evidence> byName = new ArrayList<>();
        DeviceCapabilities.nameLinks(all, ha.stream().filter(h -> h.key() != null).toList(), Map.of(), excluded)
                .forEach((deviceId, h) -> byName.add(new Evidence(deviceId, h.key(), h.name(), "NAME", null)));
        Set<UUID> seen = new HashSet<>();
        all.stream().filter(d -> scan.id().equals(d.lastScanId())).forEach(d -> seen.add(d.id()));
        Set<String> seenHa = new HashSet<>();
        ha.stream().map(HaDevice::key).filter(Objects::nonNull).forEach(seenHa::add);

        for (Change c : LinkPlanner.plan(links, auto, byName, seen, seenHa)) {
            apply(c, scan.tenantId(), scan.homeId(), scan.id(), null, now);
        }
    }

    @Transactional(readOnly = true)
    public Links links(UUID homeId) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, homeId);
        List<HaChoice> choices = control.lastHomeAssistantScan(homeId).map(control::haDevices).orElse(List.of())
                .stream().filter(h -> h.key() != null).map(h -> new HaChoice(h.key(), h.name())).toList();
        return new Links(control.deviceLinks(homeId), choices);
    }

    @Transactional(readOnly = true)
    public List<LinkEvent> events(UUID linkId) {
        DeviceLink l = control.findLink(linkId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, l.homeId());
        return control.linkEvents(linkId);
    }

    /** The user confirms the link: VERIFIED by the user; other links of either side are suspended. */
    @Transactional
    public DeviceLink confirm(UUID linkId, ClientInfo client) {
        DeviceLink l = control.lockLink(linkId).orElseThrow(ApiException::notFound);
        AuthenticatedUser user = access.requireOnHome(Permissions.DEVICE_CLASSIFY, l.homeId());
        Instant now = clock.instant();
        DeviceLink out = apply(new Change(l, l.deviceId(), l.haDeviceId(), l.haName(), l.kind(), LinkPlanner.USER,
                LinkPlanner.VERIFIED, null, l.evidence(), false, true, "CONFIRMED"), l.tenantId(), l.homeId(), null,
                user.userId(), now);
        supersede(out, user.userId(), now);
        audit.record(AuditEvent.of(AuditAction.DEVICE_LINK_CONFIRMED).tenant(user.tenantId()).user(user.userId())
                .client(client).target("DEVICE", l.deviceId()).detail("homeId", l.homeId()).detail("linkId", l.id())
                .detail("oldStatus", l.status()).build());
        return out;
    }

    /** The user revokes the link: it is never restored automatically. */
    @Transactional
    public DeviceLink revoke(UUID linkId, ClientInfo client) {
        DeviceLink l = control.lockLink(linkId).orElseThrow(ApiException::notFound);
        AuthenticatedUser user = access.requireOnHome(Permissions.DEVICE_CLASSIFY, l.homeId());
        DeviceLink out = apply(new Change(l, l.deviceId(), l.haDeviceId(), l.haName(), l.kind(), LinkPlanner.USER,
                LinkPlanner.REVOKED, "REVOKED_BY_USER", l.evidence(), false, false, "REVOKED"), l.tenantId(),
                l.homeId(), null, user.userId(), clock.instant());
        audit.record(AuditEvent.of(AuditAction.DEVICE_LINK_REVOKED).tenant(user.tenantId()).user(user.userId())
                .client(client).target("DEVICE", l.deviceId()).detail("homeId", l.homeId()).detail("linkId", l.id())
                .detail("oldStatus", l.status()).build());
        return out;
    }

    /** The user links the device to a device of Home Assistant of the last scan that read it. */
    @Transactional
    public DeviceLink correct(UUID deviceId, String haDeviceId, ClientInfo client) {
        Device d = devices.find(deviceId).orElseThrow(ApiException::notFound);
        AuthenticatedUser user = access.requireOnHome(Permissions.DEVICE_CLASSIFY, d.homeId());
        HaDevice ha = control.lastHomeAssistantScan(d.homeId()).map(control::haDevices).orElse(List.of()).stream()
                .filter(h -> haDeviceId.equals(h.key())).findFirst()
                .orElseThrow(() -> ApiException.badRequest("UNKNOWN_HOME_ASSISTANT_DEVICE",
                        "This device is not in the last inventory of Home Assistant of the home."));
        Instant now = clock.instant();
        DeviceLink before = control.lockLink(deviceId, haDeviceId).orElse(null);
        DeviceLink out = apply(new Change(before, deviceId, haDeviceId, ha.name(), "USER", LinkPlanner.USER,
                LinkPlanner.VERIFIED, null, null, true, true, "CORRECTED"), d.tenantId(), d.homeId(), null,
                user.userId(), now);
        supersede(out, user.userId(), now);
        audit.record(AuditEvent.of(AuditAction.DEVICE_LINK_CORRECTED).tenant(user.tenantId()).user(user.userId())
                .client(client).target("DEVICE", deviceId).detail("homeId", d.homeId()).detail("linkId", out.id())
                .build());
        return out;
    }

    // ---------------------------------------------------------------------------------------

    /** Other active links of the device or of the device of Home Assistant are suspended. */
    private void supersede(DeviceLink kept, UUID userId, Instant now) {
        for (DeviceLink l : control.deviceLinks(kept.homeId())) {
            if (!l.id().equals(kept.id()) && LinkPlanner.ACTIVE.contains(l.status())
                    && (l.deviceId().equals(kept.deviceId()) || l.haDeviceId().equals(kept.haDeviceId()))) {
                apply(new Change(l, l.deviceId(), l.haDeviceId(), l.haName(), l.kind(), l.source(),
                        LinkPlanner.SUSPENDED, "SUPERSEDED", l.evidence(), false, false, "SUSPENDED"), l.tenantId(),
                        l.homeId(), null, userId, now);
            }
        }
    }

    private DeviceLink apply(Change c, UUID tenantId, UUID homeId, UUID scanId, UUID userId, Instant now) {
        DeviceLink b = c.before();
        Instant verifiedAt = c.verifiedNow() ? now
                : LinkPlanner.VERIFIED.equals(c.status()) && b != null ? b.verifiedAt() : null;
        DeviceLink l;
        if (b == null) {
            l = new DeviceLink(UUID.randomUUID(), tenantId, homeId, c.deviceId(), c.haId(), trim(c.haName()),
                    c.kind(), c.source(), c.status(), c.reason(), c.evidence(), scanId, scanId, now, now, verifiedAt);
            control.insertLink(l);
        } else {
            l = new DeviceLink(b.id(), b.tenantId(), b.homeId(), b.deviceId(), b.haDeviceId(),
                    c.haName() == null ? b.haName() : trim(c.haName()), c.kind(), c.source(), c.status(), c.reason(),
                    c.evidence(), c.newOrigin() && scanId != null ? scanId : b.originScanId(),
                    scanId != null ? scanId : b.lastScanId(), b.createdAt(), now, verifiedAt);
            control.updateLink(l);
        }
        if (c.action() != null) {
            control.insertEvent(l, c.action(), b == null ? null : b.status(), c.evidence(), scanId, userId, now);
        }
        return l;
    }

    private static String trim(String s) {
        return s == null || s.isBlank() ? null : s.length() > 255 ? s.substring(0, 255) : s;
    }

}
