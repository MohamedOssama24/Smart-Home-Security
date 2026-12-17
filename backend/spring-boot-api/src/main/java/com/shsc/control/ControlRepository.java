package com.shsc.control;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import com.shsc.shared.persistence.Sql;

/**
 * Data of the device interactions (M25, ADR-084): what the last scans saw about each device and
 * the messages sent to the devices. RLS: current tenant.
 */
@Repository
public class ControlRepository {

    /**
     * A device of the Home Assistant registry of the last scan that read it. haDeviceId is its id
     * in Home Assistant (ADR-086), notifyEvidence how Home Assistant ties notifyService to it.
     */
    public record HaDevice(String haDeviceId, String name, List<String> macs, List<String> domains,
            String notifyService, String notifyEvidence, List<String> ips) {

        public HaDevice(String name, List<String> macs, List<String> domains, String notifyService) {
            this(null, name, macs, domains, notifyService, null, List.of());
        }

        /** Key that follows the device across scans: its id, or its first MAC for older agents. */
        public String key() {
            if (haDeviceId != null) {
                return haDeviceId;
            }
            return macs.isEmpty() ? null : "mac-" + macs.get(0).replace(":", "");
        }
    }

    /**
     * Evidence of one scan that a Home Assistant device is a device of the home: same MAC, or an
     * address that Home Assistant reports and that the scan saw on the device (value: the MAC or IP).
     */
    public record Link(UUID deviceId, int position, String kind, String value) {
    }

    /** A link kept across scans (ADR-086). */
    public record DeviceLink(UUID id, UUID tenantId, UUID homeId, UUID deviceId, String haDeviceId, String haName,
            String kind, String source, String status, String reason, String evidence, UUID originScanId,
            UUID lastScanId, Instant createdAt, Instant updatedAt, Instant verifiedAt) {
    }

    /** A change of state of a link, automatic (no user) or by a user. */
    public record LinkEvent(UUID id, UUID linkId, String action, String oldStatus, String newStatus, String reason,
            String evidence, UUID scanId, UUID actorUserId, Instant createdAt) {
    }

    public record Message(UUID id, UUID tenantId, UUID homeId, UUID deviceId, String deviceName, UUID broadcastId,
            UUID agentId, String channel, String target, String title, String body, String status, String errorCode,
            UUID requestedBy, Instant createdAt, Instant expiresAt, Instant dispatchedAt, Instant completedAt,
            String haDeviceId) {
    }

    private static final String COLUMNS = """
            id, tenant_id, home_id, device_id, device_name, broadcast_id, agent_id, channel, target, title, body,
            status, error_code, requested_by, created_at, expires_at, dispatched_at, completed_at, ha_device_id""";

    private final JdbcClient jdbc;

    public ControlRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** The last scan of the home that read Home Assistant, if any. */
    public Optional<UUID> lastHomeAssistantScan(UUID homeId) {
        return jdbc.sql("""
                SELECT s.id FROM scans s JOIN scan_home_assistant h ON h.scan_id = s.id
                WHERE s.home_id = :home ORDER BY s.requested_at DESC LIMIT 1""")
                .param("home", homeId).query(UUID.class).optional();
    }

    /** Devices of the Home Assistant registry read by a scan, in their order. */
    public List<HaDevice> haDevices(UUID scanId) {
        return jdbc.sql("""
                SELECT ha_device_id, name, array_to_string(macs, ',') AS macs,
                    array_to_string(domains, ',') AS domains, notify_service, notify_evidence,
                    array_to_string(ips, ',') AS ips
                FROM scan_gateway_devices WHERE scan_id = :scan ORDER BY position""")
                .param("scan", scanId)
                .query((rs, n) -> new HaDevice(rs.getString("ha_device_id"), rs.getString("name"),
                        split(rs.getString("macs")), split(rs.getString("domains")), rs.getString("notify_service"),
                        rs.getString("notify_evidence"), split(rs.getString("ips"))))
                .list();
    }

    /**
     * Devices of the home that have a MAC (main or of an interface) of a Home Assistant device, or
     * that were seen in the same scan at an address that the Home Assistant device reports (ADR-085).
     */
    public List<Link> links(UUID homeId, UUID scanId) {
        return jdbc.sql("""
                SELECT d.id AS device_id, g.position, 'MAC' AS kind, min(m) AS value
                FROM devices d JOIN scan_gateway_devices g ON g.scan_id = :scan
                CROSS JOIN LATERAL unnest(g.macs) m
                WHERE d.home_id = :home
                  AND (d.mac::text = m
                       OR EXISTS (SELECT 1 FROM device_interfaces i WHERE i.device_id = d.id AND i.mac::text = m))
                GROUP BY d.id, g.position
                UNION ALL
                SELECT d.id, g.position, 'IP', min(host(a.address))
                FROM devices d JOIN device_addresses a ON a.device_id = d.id AND a.last_scan_id = :scan
                JOIN scan_gateway_devices g ON g.scan_id = :scan
                WHERE d.home_id = :home AND cardinality(g.ips) > 0 AND host(a.address) = ANY (g.ips)
                GROUP BY d.id, g.position""")
                .param("home", homeId).param("scan", scanId)
                .query((rs, n) -> new Link(rs.getObject("device_id", UUID.class), rs.getInt("position"),
                        rs.getString("kind"), rs.getString("value")))
                .list();
    }

    /** Whether the scan read Home Assistant. */
    public boolean readHomeAssistant(UUID scanId) {
        return jdbc.sql("SELECT count(*) FROM scan_home_assistant WHERE scan_id = :scan")
                .param("scan", scanId).query(Integer.class).single() > 0;
    }

    private static final String LINK_COLUMNS = """
            id, tenant_id, home_id, device_id, ha_device_id, ha_name, kind, source, status, reason, evidence,
            origin_scan_id, last_scan_id, created_at, updated_at, verified_at""";

    public List<DeviceLink> deviceLinks(UUID homeId) {
        return jdbc.sql("SELECT " + LINK_COLUMNS + " FROM device_links WHERE home_id = :home ORDER BY created_at, id")
                .param("home", homeId).query(ControlRepository::mapLink).list();
    }

    public Optional<DeviceLink> findLink(UUID id) {
        return jdbc.sql("SELECT " + LINK_COLUMNS + " FROM device_links WHERE id = :id")
                .param("id", id).query(ControlRepository::mapLink).optional();
    }

    public Optional<DeviceLink> lockLink(UUID id) {
        return jdbc.sql("SELECT " + LINK_COLUMNS + " FROM device_links WHERE id = :id FOR UPDATE")
                .param("id", id).query(ControlRepository::mapLink).optional();
    }

    public Optional<DeviceLink> lockLink(UUID deviceId, String haDeviceId) {
        return jdbc.sql("SELECT " + LINK_COLUMNS
                + " FROM device_links WHERE device_id = :device AND ha_device_id = :ha FOR UPDATE")
                .param("device", deviceId).param("ha", haDeviceId).query(ControlRepository::mapLink).optional();
    }

    public void insertLink(DeviceLink l) {
        jdbc.sql("""
                INSERT INTO device_links (id, tenant_id, home_id, device_id, ha_device_id, ha_name, kind, source,
                    status, reason, evidence, origin_scan_id, last_scan_id, created_at, updated_at, verified_at)
                VALUES (:id, :tenant, :home, :device, :ha, :name, :kind, :source, :status, :reason, :evidence,
                    :origin, :last, :at, :at, :verified)""")
                .param("id", l.id()).param("tenant", l.tenantId()).param("home", l.homeId())
                .param("device", l.deviceId()).param("ha", l.haDeviceId()).param("name", l.haName())
                .param("kind", l.kind()).param("source", l.source()).param("status", l.status())
                .param("reason", l.reason()).param("evidence", l.evidence()).param("origin", l.originScanId())
                .param("last", l.lastScanId()).param("at", Sql.ts(l.createdAt()))
                .param("verified", Sql.ts(l.verifiedAt()))
                .update();
    }

    public void updateLink(DeviceLink l) {
        jdbc.sql("""
                UPDATE device_links SET ha_name = :name, kind = :kind, source = :source, status = :status,
                    reason = :reason, evidence = :evidence, origin_scan_id = :origin, last_scan_id = :last,
                    updated_at = :at, verified_at = :verified
                WHERE id = :id""")
                .param("id", l.id()).param("name", l.haName()).param("kind", l.kind()).param("source", l.source())
                .param("status", l.status()).param("reason", l.reason()).param("evidence", l.evidence())
                .param("origin", l.originScanId()).param("last", l.lastScanId()).param("at", Sql.ts(l.updatedAt()))
                .param("verified", Sql.ts(l.verifiedAt()))
                .update();
    }

    public void insertEvent(DeviceLink l, String action, String oldStatus, String evidence, UUID scanId,
            UUID actorUserId, Instant at) {
        jdbc.sql("""
                INSERT INTO device_link_events (tenant_id, home_id, link_id, action, old_status, new_status, reason,
                    evidence, scan_id, actor_user_id, created_at)
                VALUES (:tenant, :home, :link, :action, :old, :new, :reason, :evidence, :scan, :actor, :at)""")
                .param("tenant", l.tenantId()).param("home", l.homeId()).param("link", l.id())
                .param("action", action).param("old", oldStatus).param("new", l.status()).param("reason", l.reason())
                .param("evidence", evidence).param("scan", scanId).param("actor", actorUserId)
                .param("at", Sql.ts(at))
                .update();
    }

    public List<LinkEvent> linkEvents(UUID linkId) {
        return jdbc.sql("""
                SELECT id, link_id, action, old_status, new_status, reason, evidence, scan_id, actor_user_id,
                    created_at
                FROM device_link_events WHERE link_id = :link ORDER BY created_at, id""")
                .param("link", linkId)
                .query((rs, n) -> new LinkEvent(rs.getObject("id", UUID.class), rs.getObject("link_id", UUID.class),
                        rs.getString("action"), rs.getString("old_status"), rs.getString("new_status"),
                        rs.getString("reason"), rs.getString("evidence"), rs.getObject("scan_id", UUID.class),
                        rs.getObject("actor_user_id", UUID.class), Sql.instant(rs, "created_at")))
                .list();
    }

    private static DeviceLink mapLink(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new DeviceLink(rs.getObject("id", UUID.class), rs.getObject("tenant_id", UUID.class),
                rs.getObject("home_id", UUID.class), rs.getObject("device_id", UUID.class),
                rs.getString("ha_device_id"), rs.getString("ha_name"), rs.getString("kind"), rs.getString("source"),
                rs.getString("status"), rs.getString("reason"), rs.getString("evidence"),
                rs.getObject("origin_scan_id", UUID.class), rs.getObject("last_scan_id", UUID.class),
                Sql.instant(rs, "created_at"), Sql.instant(rs, "updated_at"), Sql.instant(rs, "verified_at"));
    }

    /** Protocols each device of the home spoke in its last scan (docs/18 §5). */
    public Map<UUID, Set<String>> protocols(UUID homeId) {
        Map<UUID, Set<String>> out = new HashMap<>();
        jdbc.sql("""
                SELECT p.device_id, p.protocol FROM detected_protocols p
                JOIN devices d ON d.id = p.device_id AND d.last_scan_id = p.scan_id
                WHERE d.home_id = :home""")
                .param("home", homeId)
                .query((rs, n) -> out.computeIfAbsent(rs.getObject("device_id", UUID.class), k -> new TreeSet<>())
                        .add(rs.getString("protocol")))
                .list();
        return out;
    }

    public void insert(Message m) {
        jdbc.sql("""
                INSERT INTO device_messages (id, tenant_id, home_id, device_id, device_name, broadcast_id, agent_id,
                    channel, target, title, body, status, requested_by, created_at, expires_at, ha_device_id)
                VALUES (:id, :tenant, :home, :device, :name, :broadcast, :agent, :channel, :target, :title, :body,
                    'QUEUED', :by, :at, :expires, :ha)""")
                .param("ha", m.haDeviceId())
                .param("id", m.id()).param("tenant", m.tenantId()).param("home", m.homeId())
                .param("device", m.deviceId()).param("name", m.deviceName()).param("broadcast", m.broadcastId())
                .param("agent", m.agentId()).param("channel", m.channel()).param("target", m.target())
                .param("title", m.title()).param("body", m.body()).param("by", m.requestedBy())
                .param("at", Sql.ts(m.createdAt())).param("expires", Sql.ts(m.expiresAt()))
                .update();
    }

    /** Takes the oldest queued, not expired message of the agent: QUEUED → DISPATCHED. */
    public Optional<Message> dispatchNext(UUID agentId, Instant now) {
        return jdbc.sql("""
                UPDATE device_messages SET status = 'DISPATCHED', dispatched_at = :now
                WHERE id = (SELECT id FROM device_messages
                            WHERE agent_id = :agent AND status = 'QUEUED' AND expires_at > :now
                            ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
                RETURNING\s""" + COLUMNS)
                .param("agent", agentId).param("now", Sql.ts(now))
                .query(ControlRepository::map).optional();
    }

    public Optional<Message> lock(UUID id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM device_messages WHERE id = :id FOR UPDATE")
                .param("id", id).query(ControlRepository::map).optional();
    }

    public void complete(UUID id, String status, String errorCode, Instant now) {
        jdbc.sql("""
                UPDATE device_messages SET status = :status, error_code = :error, completed_at = :now
                WHERE id = :id""")
                .param("id", id).param("status", status).param("error", errorCode).param("now", Sql.ts(now))
                .update();
    }

    /** Messages never delivered in time become EXPIRED. */
    public void expire(UUID homeId, Instant now) {
        jdbc.sql("""
                UPDATE device_messages SET status = 'EXPIRED', completed_at = :now
                WHERE home_id = :home AND status IN ('QUEUED', 'DISPATCHED') AND expires_at <= :now""")
                .param("home", homeId).param("now", Sql.ts(now)).update();
    }

    public List<Message> ofHome(UUID homeId, int limit) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM device_messages WHERE home_id = :home "
                + "ORDER BY created_at DESC, id LIMIT :limit")
                .param("home", homeId).param("limit", limit).query(ControlRepository::map).list();
    }

    /** Messages (one per device) requested for the home since the instant: rate limit. */
    public int countSince(UUID homeId, Instant since) {
        return jdbc.sql("SELECT count(*) FROM device_messages WHERE home_id = :home AND created_at >= :since")
                .param("home", homeId).param("since", Sql.ts(since)).query(Integer.class).single();
    }

    private static Message map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new Message(rs.getObject("id", UUID.class), rs.getObject("tenant_id", UUID.class),
                rs.getObject("home_id", UUID.class), rs.getObject("device_id", UUID.class),
                rs.getString("device_name"), rs.getObject("broadcast_id", UUID.class),
                rs.getObject("agent_id", UUID.class), rs.getString("channel"), rs.getString("target"),
                rs.getString("title"), rs.getString("body"), rs.getString("status"), rs.getString("error_code"),
                rs.getObject("requested_by", UUID.class), Sql.instant(rs, "created_at"),
                Sql.instant(rs, "expires_at"), Sql.instant(rs, "dispatched_at"), Sql.instant(rs, "completed_at"),
                rs.getString("ha_device_id"));
    }

    private static List<String> split(String s) {
        return s == null || s.isEmpty() ? List.of() : new ArrayList<>(Arrays.asList(s.split(",")));
    }
}
