package com.shsc.control;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.shsc.agents.auth.AgentPrincipal;
import com.shsc.agents.management.AgentRepository;
import com.shsc.agents.management.AgentRepository.Agent;
import com.shsc.agents.runtime.AgentRuntimeService;
import com.shsc.agents.runtime.AgentRuntimeService.Connectivity;
import com.shsc.audit.AuditAction;
import com.shsc.audit.AuditEvent;
import com.shsc.audit.AuditLog;
import com.shsc.control.ControlRepository.Message;
import com.shsc.control.DeviceCapabilities.Capabilities;
import com.shsc.control.DeviceCapabilities.Context;
import com.shsc.control.DeviceCapabilities.Status;
import com.shsc.devices.DeviceRepository;
import com.shsc.devices.DeviceRepository.Device;
import com.shsc.homes.HomeRepository;
import com.shsc.identity.access.AccessPolicy;
import com.shsc.identity.access.AuthenticatedUser;
import com.shsc.identity.access.Permissions;
import com.shsc.networks.NetworkRepository;
import com.shsc.scans.AgentJobService.SignedJob;
import com.shsc.scans.JobSigner;
import com.shsc.scans.ScanJobNotifier;
import com.shsc.shared.web.ApiException;
import com.shsc.shared.web.ClientInfo;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Capabilities of the devices and messages shown on them (M25 part 1, ADR-084).
 * <ul>
 * <li>{@code device:read} to see the capabilities and the history, {@code device:message} to send;</li>
 * <li>every message needs an explicit confirmation; a broadcast needs the token of its preview,
 * which changes when the recipients or the text change;</li>
 * <li>only the agent of the home delivers, through a signed job, and only through a channel
 * that the device really supports; the backend never contacts the devices;</li>
 * <li>audit without the text of the message; notifications to the owner stay in the alerts.</li>
 * </ul>
 */
@Service
public class ControlService {

    public record Preview(List<Capabilities> recipients, List<Capabilities> excluded, String previewToken,
            String title, String message) {
    }

    public record Broadcast(UUID broadcastId, List<Message> messages) {
    }

    public static final int MAX_TITLE = 60;
    public static final int MAX_BODY = 500;
    static final int MAX_RECIPIENTS = 50;
    static final int MAX_PER_HOUR = 60;
    static final Duration EXPIRES_AFTER = Duration.ofMinutes(10);
    static final String AGENT_CAPABILITY = "HA_NOTIFY";
    public static final String JOB_KIND = "DEVICE_MESSAGE";

    private final ControlRepository control;
    private final DeviceRepository devices;
    private final HomeRepository homes;
    private final NetworkRepository networks;
    private final AgentRepository agents;
    private final AccessPolicy access;
    private final AuditLog audit;
    private final JobSigner signer;
    private final ScanJobNotifier notifier;
    private final JsonMapper json;
    private final Clock clock;
    private final com.shsc.agents.auth.AgentAuthService agentAuth;

    public ControlService(ControlRepository control, DeviceRepository devices, HomeRepository homes,
            NetworkRepository networks, AgentRepository agents, AccessPolicy access, AuditLog audit, JobSigner signer,
            ScanJobNotifier notifier, JsonMapper json, Clock clock, com.shsc.agents.auth.AgentAuthService agentAuth) {
        this.agentAuth = agentAuth;
        this.control = control;
        this.devices = devices;
        this.homes = homes;
        this.networks = networks;
        this.agents = agents;
        this.access = access;
        this.audit = audit;
        this.signer = signer;
        this.notifier = notifier;
        this.json = json;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public List<Capabilities> capabilities(UUID homeId) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, homeId);
        return compute(homeId, devices.forHome(homeId));
    }

    @Transactional(readOnly = true)
    public Capabilities capabilities(UUID homeId, UUID deviceId) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, homeId);
        return one(homeId, deviceId);
    }

    @Transactional(readOnly = true)
    public Capabilities deviceCapabilities(UUID deviceId) {
        Device d = devices.find(deviceId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, d.homeId());
        return one(d.homeId(), deviceId);
    }

    @Transactional
    public List<Message> history(UUID homeId) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_READ, homeId);
        control.expire(homeId, clock.instant());
        return control.ofHome(homeId, 100);
    }

    /** Sends a message to one device; it must support it and the user must confirm. */
    @Transactional
    public Message send(UUID deviceId, String title, String body, boolean confirm, ClientInfo client) {
        Device d = devices.find(deviceId).orElseThrow(ApiException::notFound);
        AuthenticatedUser user = access.requireOnHome(Permissions.DEVICE_MESSAGE, d.homeId());
        String t = title(title);
        String b = body(body);
        requireConfirmation(confirm);
        Capabilities c = one(d.homeId(), deviceId);
        if (c.message().status() != Status.SUPPORTED) {
            throw new ApiException(HttpStatus.CONFLICT, "MESSAGE_NOT_SUPPORTED",
                    "This device cannot show messages: see its capabilities for the alternatives.",
                    Map.of("reason", c.message().reason() == null ? "" : c.message().reason()));
        }
        Agent agent = deliveringAgent(d.homeId());
        rateLimit(d.homeId(), 1);
        Message m = queue(user, d.homeId(), c, null, agent, t, b);
        audit.record(AuditEvent.of(AuditAction.DEVICE_MESSAGE_SENT).tenant(user.tenantId()).user(user.userId())
                .client(client).target("DEVICE", deviceId).detail("homeId", d.homeId()).detail("messageId", m.id())
                .detail("channel", m.channel()).detail("length", b.length()).build());
        notifier.notifyAfterCommit(agent.id());
        return m;
    }

    /** Recipients of a broadcast and devices excluded with their reason; nothing is sent. */
    @Transactional(readOnly = true)
    public Preview preview(UUID homeId, String title, String body) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        access.requireOnHome(Permissions.DEVICE_MESSAGE, homeId);
        return preview(homeId, title(title), body(body), compute(homeId, devices.forHome(homeId)));
    }

    /** Sends the message to all the recipients of the preview, if they did not change meanwhile. */
    @Transactional
    public Broadcast broadcast(UUID homeId, String title, String body, String previewToken, boolean confirm,
            ClientInfo client) {
        homes.find(homeId).orElseThrow(ApiException::notFound);
        AuthenticatedUser user = access.requireOnHome(Permissions.DEVICE_MESSAGE, homeId);
        String t = title(title);
        String b = body(body);
        requireConfirmation(confirm);
        Preview p = preview(homeId, t, b, compute(homeId, devices.forHome(homeId)));
        if (previewToken == null || !MessageDigest.isEqual(previewToken.getBytes(StandardCharsets.UTF_8),
                p.previewToken().getBytes(StandardCharsets.UTF_8))) {
            throw ApiException.conflict("PREVIEW_CHANGED",
                    "The recipients or the text changed after the preview: check the preview again.");
        }
        if (p.recipients().isEmpty()) {
            throw ApiException.conflict("NO_RECIPIENTS", "No device of this home can show messages.");
        }
        if (p.recipients().size() > MAX_RECIPIENTS) {
            throw ApiException.badRequest("TOO_MANY_RECIPIENTS", "At most " + MAX_RECIPIENTS + " devices at a time.");
        }
        Agent agent = deliveringAgent(homeId);
        rateLimit(homeId, p.recipients().size());
        UUID broadcastId = UUID.randomUUID();
        List<Message> out = new ArrayList<>();
        for (Capabilities c : p.recipients()) {
            out.add(queue(user, homeId, c, broadcastId, agent, t, b));
        }
        audit.record(AuditEvent.of(AuditAction.DEVICE_MESSAGE_BROADCAST).tenant(user.tenantId()).user(user.userId())
                .client(client).target("HOME", homeId).detail("broadcastId", broadcastId)
                .detail("recipients", out.size()).detail("excluded", p.excluded().size())
                .detail("length", b.length()).build());
        notifier.notifyAfterCommit(agent.id());
        return new Broadcast(broadcastId, out);
    }

    /**
     * Next message of the agent as a signed job (same key and checks as the scan jobs). Just before
     * it leaves, the link and the recipient are checked again (ADR-086): a message whose device is
     * no longer linked by a VERIFIED link to the same device of Home Assistant, or whose target
     * changed, fails without being sent.
     */
    public Optional<SignedJob> nextMessage(AgentPrincipal agent) {
        Instant now = clock.instant();
        for (int i = 0; i < MAX_RECHECKS; i++) {
            Optional<Message> next = control.dispatchNext(agent.agentId(), now);
            if (next.isEmpty()) {
                return Optional.empty();
            }
            Message m = next.get();
            String problem = recheck(m);
            if (problem == null) {
                return Optional.of(sign(m, now));
            }
            control.complete(m.id(), "FAILED", problem, now);
            audit.record(AuditEvent.of(AuditAction.DEVICE_MESSAGE_DELIVERY).tenant(m.tenantId())
                    .agent(agent.agentId()).target("DEVICE_MESSAGE", m.id()).detail("homeId", m.homeId())
                    .detail("status", "FAILED").detail("errorCode", problem).build());
        }
        return Optional.empty();
    }

    static final int MAX_RECHECKS = 20;

    /** Why the message can no longer be sent, null when its link and recipient are unchanged. */
    private String recheck(Message m) {
        if (m.deviceId() == null) {
            return "DEVICE_REMOVED";
        }
        Capabilities c = compute(m.homeId(), devices.forHome(m.homeId())).stream()
                .filter(x -> x.deviceId().equals(m.deviceId())).findFirst().orElse(null);
        if (c == null) {
            return "DEVICE_REMOVED";
        }
        if (c.link() == null || !"VERIFIED".equals(c.link().status())
                || !c.link().haDeviceId().equals(m.haDeviceId())) {
            return "LINK_CHANGED";
        }
        if (c.message().status() == Status.DISABLED) {
            return "MESSAGES_DISABLED_ON_AGENT";
        }
        if (c.message().status() != Status.SUPPORTED || !m.target().equals(c.message().target())) {
            return "TARGET_CHANGED";
        }
        return null;
    }

    /** Outcome reported by the agent: SENT (accepted by the channel) or FAILED with a code. */
    @Transactional
    public Message result(AgentPrincipal agent, UUID messageId, String status, String errorCode) {
        agentAuth.requireHome(agent);
        Message m = control.lock(messageId).filter(x -> x.agentId().equals(agent.agentId()))
                .orElseThrow(ApiException::notFound);
        if (!"DISPATCHED".equals(m.status())) {
            if (m.status().equals(status)) {
                return m; // repeated answer
            }
            throw ApiException.conflict("MESSAGE_NOT_DISPATCHED", "This message is not waiting for a result.");
        }
        control.complete(messageId, status, "FAILED".equals(status) ? errorCode : null, clock.instant());
        audit.record(AuditEvent.of(AuditAction.DEVICE_MESSAGE_DELIVERY).tenant(m.tenantId()).agent(agent.agentId())
                .target("DEVICE_MESSAGE", messageId).detail("homeId", m.homeId()).detail("status", status)
                .detail("errorCode", errorCode == null ? "" : errorCode).build());
        return control.lock(messageId).orElseThrow();
    }

    // ---------------------------------------------------------------------------------------

    private Capabilities one(UUID homeId, UUID deviceId) {
        List<Device> all = devices.forHome(homeId);
        if (all.stream().noneMatch(d -> d.id().equals(deviceId))) {
            throw ApiException.notFound();
        }
        return compute(homeId, all).stream().filter(c -> c.deviceId().equals(deviceId)).findFirst()
                .orElseThrow(ApiException::notFound);
    }

    private List<Capabilities> compute(UUID homeId, List<Device> all) {
        Optional<UUID> haScan = control.lastHomeAssistantScan(homeId);
        Context ctx = new Context(haScan.isPresent(),
                haScan.map(control::haDevices).orElse(List.of()),
                control.deviceLinks(homeId),
                control.protocols(homeId),
                agents.forHome(homeId).stream().anyMatch(a -> messagesEnabled(a)
                        && AgentRuntimeService.connectivity(a, clock.instant()) != Connectivity.REVOKED));
        return DeviceCapabilities.of(all, ctx);
    }

    private Preview preview(UUID homeId, String title, String body, List<Capabilities> all) {
        List<Capabilities> recipients = all.stream().filter(c -> c.message().status() == Status.SUPPORTED)
                .sorted(Comparator.comparing(Capabilities::deviceId)).toList();
        List<Capabilities> excluded = all.stream().filter(c -> c.message().status() != Status.SUPPORTED).toList();
        StringBuilder canonical = new StringBuilder(homeId.toString()).append('\n')
                .append(title == null ? "" : title).append('\n').append(body);
        recipients.forEach(c -> canonical.append('\n').append(c.deviceId()).append('=').append(c.message().target()));
        return new Preview(recipients, excluded, sha256(canonical.toString()), title, body);
    }

    private Message queue(AuthenticatedUser user, UUID homeId, Capabilities c, UUID broadcastId, Agent agent,
            String title, String body) {
        Instant now = clock.instant();
        Message m = new Message(UUID.randomUUID(), user.tenantId(), homeId, c.deviceId(), c.deviceName(), broadcastId,
                agent.id(), c.message().channel(), c.message().target(), title, body, "QUEUED", null, user.userId(),
                now, now.plus(EXPIRES_AFTER), null, null, c.link().haDeviceId());
        control.insert(m);
        return m;
    }

    /** The online agent of the home where the owner enabled the messages. */
    private Agent deliveringAgent(UUID homeId) {
        Instant now = clock.instant();
        List<Agent> enabled = agents.forHome(homeId).stream().filter(this::messagesEnabled).toList();
        if (enabled.isEmpty()) {
            throw ApiException.conflict("MESSAGES_DISABLED_ON_AGENT",
                    "Messages are disabled on the agent of this home (read-only by default).");
        }
        return enabled.stream().filter(a -> AgentRuntimeService.connectivity(a, now) == Connectivity.ONLINE)
                .max(Comparator.comparing(Agent::lastHeartbeatAt))
                .orElseThrow(() -> ApiException.conflict("AGENT_OFFLINE",
                        "No agent of this home is online: start the agent and try again."));
    }

    private boolean messagesEnabled(Agent a) {
        if (a.capabilitiesJson() == null) {
            return false;
        }
        JsonNode list = json.readTree(a.capabilitiesJson()).get("deviceControl");
        if (list == null || !list.isArray()) {
            return false;
        }
        for (JsonNode n : list) {
            if (AGENT_CAPABILITY.equals(n.asString())) {
                return true;
            }
        }
        return false;
    }

    private void rateLimit(UUID homeId, int more) {
        if (control.countSince(homeId, clock.instant().minus(Duration.ofHours(1))) + more > MAX_PER_HOUR) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "MESSAGE_RATE_LIMIT",
                    "Too many messages for this home in the last hour (at most " + MAX_PER_HOUR + ").");
        }
    }

    private SignedJob sign(Message m, Instant now) {
        Map<String, Object> job = new LinkedHashMap<>();
        job.put("schemaVersion", 1);
        job.put("kind", JOB_KIND);
        job.put("messageId", m.id());
        job.put("agentId", m.agentId());
        job.put("homeId", m.homeId());
        job.put("channel", m.channel());
        job.put("target", m.target());
        // the agent checks again that Home Assistant ties the target to this device (ADR-086)
        job.put("haDeviceId", m.haDeviceId());
        if (m.title() != null) {
            job.put("title", m.title());
        }
        job.put("message", m.body());
        // the agent contacts Home Assistant only inside the authorized networks of the home
        job.put("targets", networks.forHome(m.homeId()).stream().filter(n -> n.authorization() != null)
                .map(n -> Map.of("networkId", n.id(), "cidr", n.cidr())).toList());
        job.put("issuedAt", now.toString());
        job.put("expiresAt", m.expiresAt().toString());
        byte[] payload = json.writeValueAsString(job).getBytes(StandardCharsets.UTF_8);
        return new SignedJob(Base64.getUrlEncoder().withoutPadding().encodeToString(payload), signer.sign(payload),
                signer.keyId());
    }

    static String title(String title) {
        if (title == null || title.isBlank()) {
            return null;
        }
        String t = title.strip();
        if (t.length() > MAX_TITLE || t.chars().anyMatch(Character::isISOControl)) {
            throw ApiException.badRequest("INVALID_MESSAGE", "The title has at most " + MAX_TITLE
                    + " characters, without control characters.");
        }
        return t;
    }

    static String body(String body) {
        String b = body == null ? "" : body.strip().replace("\r\n", "\n");
        if (b.isEmpty() || b.length() > MAX_BODY || b.chars().anyMatch(ch -> ch != '\n' && Character.isISOControl(ch))) {
            throw ApiException.badRequest("INVALID_MESSAGE", "The message has 1 to " + MAX_BODY
                    + " characters, without control characters.");
        }
        return b;
    }

    private static void requireConfirmation(boolean confirm) {
        if (!confirm) {
            throw ApiException.badRequest("CONFIRMATION_REQUIRED", "Confirm the sending explicitly.");
        }
    }

    private static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
