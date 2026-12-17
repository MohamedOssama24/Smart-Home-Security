package com.shsc.control;

import java.text.Normalizer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.shsc.control.ControlRepository.HaDevice;
import com.shsc.control.ControlRepository.DeviceLink;
import com.shsc.devices.DeviceRepository.Device;

/**
 * What SHSC can really do with each device (M25, ADR-084), from evidence only: nothing is
 * declared without a protocol or an integration that proves it.
 * <ul>
 * <li>READ: protocols that answered with information about the device (Home Assistant registry,
 * UPnP description, SNMP, mDNS, NetBIOS, TR-064);</li>
 * <li>COMMAND: entities of the device in Home Assistant whose domain accepts actions (detected;
 * execution comes in a later part);</li>
 * <li>MESSAGE: a notify service of Home Assistant bound to the device, and an agent of the home
 * where the owner enabled the messages.</li>
 * </ul>
 */
public final class DeviceCapabilities {

    public enum Status { SUPPORTED, DISABLED, NOT_SUPPORTED }

    public static final String CHANNEL_HA_NOTIFY = "HOME_ASSISTANT_NOTIFY";

    /** Domains of Home Assistant entities that accept actions (services that change something). */
    static final Set<String> COMMAND_DOMAINS = Set.of("alarm_control_panel", "button", "climate", "cover", "fan",
            "humidifier", "lawn_mower", "light", "lock", "media_player", "number", "remote", "select", "siren",
            "switch", "vacuum", "valve", "water_heater");

    private static final Map<String, String> READ_PROTOCOLS = Map.of("UPNP", "UPNP", "SSDP", "UPNP", "SNMP", "SNMP",
            "MDNS", "MDNS", "NETBIOS", "NETBIOS", "TR064", "TR064");

    public record Read(Status status, List<String> channels) {
    }

    public record Command(Status status, List<String> channels, List<String> domains, boolean executable,
            String reason, List<String> alternatives) {
    }

    public record Message(Status status, String channel, String target, String link, String reason,
            List<String> alternatives) {
    }

    /**
     * The link of the device to Home Assistant (ADR-086): kind MAC, IP, NAME or USER, source
     * AUTOMATIC or USER, status VERIFIED, PROBABLE, UNVERIFIED or SUSPENDED (with its reason).
     */
    public record LinkInfo(UUID id, String haDeviceId, String kind, String source, String status, String reason,
            String evidence, UUID originScanId, UUID lastScanId, Instant verifiedAt, Instant updatedAt) {
    }

    public record Capabilities(UUID deviceId, String deviceName, String category, String homeAssistantName,
            LinkInfo link, Read read, Command command, Message message) {
    }

    /** Inputs for one home: the links are those kept across scans (ADR-086). */
    public record Context(boolean homeAssistantSeen, List<HaDevice> haDevices, List<DeviceLink> links,
            Map<UUID, Set<String>> protocols, boolean messagesEnabled) {
    }

    private static final List<String> RANK = List.of("VERIFIED", "PROBABLE", "UNVERIFIED", "SUSPENDED");

    private DeviceCapabilities() {
    }

    /**
     * Only a VERIFIED link enables commands and messages; PROBABLE, UNVERIFIED and SUSPENDED links
     * are shown with their reason. Two verified links on the same side are ambiguous. A notify
     * target that would end up on two devices is given to neither.
     */
    public static List<Capabilities> of(List<Device> devices, Context ctx) {
        Map<String, HaDevice> haByKey = new HashMap<>();
        for (HaDevice h : ctx.haDevices()) {
            if (h.key() != null) {
                haByKey.putIfAbsent(h.key(), h);
            }
        }
        Map<UUID, DeviceLink> best = new HashMap<>();
        Map<UUID, Integer> verifiedOfDevice = new HashMap<>();
        Map<String, Integer> verifiedOfHa = new HashMap<>();
        for (DeviceLink l : ctx.links()) {
            int rank = RANK.indexOf(l.status());
            if (rank < 0) {
                continue; // REVOKED
            }
            if (rank == 0) {
                verifiedOfDevice.merge(l.deviceId(), 1, Integer::sum);
                verifiedOfHa.merge(l.haDeviceId(), 1, Integer::sum);
            }
            DeviceLink current = best.get(l.deviceId());
            if (current == null || rank < RANK.indexOf(current.status())) {
                best.put(l.deviceId(), l);
            }
        }
        List<Capabilities> out = new ArrayList<>();
        for (Device d : devices) {
            DeviceLink l = best.get(d.id());
            if (l == null) {
                out.add(of(d, null, null, null, ctx));
                continue;
            }
            HaDevice ha = haByKey.get(l.haDeviceId());
            LinkInfo info = new LinkInfo(l.id(), l.haDeviceId(), l.kind(), l.source(), l.status(), l.reason(),
                    l.evidence(), l.originScanId(), l.lastScanId(), l.verifiedAt(), l.updatedAt());
            boolean ambiguous = "VERIFIED".equals(l.status()) && (verifiedOfDevice.get(d.id()) > 1
                    || verifiedOfHa.get(l.haDeviceId()) > 1)
                    || "SUSPENDED".equals(l.status()) && "AMBIGUOUS".equals(l.reason());
            String reason = ambiguous ? "AMBIGUOUS_LINK" : switch (l.status()) {
                case "PROBABLE" -> "LINK_PROBABLE";
                case "UNVERIFIED" -> "LINK_NOT_VERIFIED";
                case "SUSPENDED" -> "LINK_SUSPENDED";
                default -> null;
            };
            String label = ambiguous ? "AMBIGUOUS" : l.kind();
            String name = ha != null ? ha.name() : l.haName();
            out.add(reason == null ? of(d, ha, label, info, ctx) : unverified(d, name, label, info, reason, ctx));
        }
        return unique(out);
    }

    /** A notify target claimed by more than one device reaches none of them. */
    static List<Capabilities> unique(List<Capabilities> all) {
        Map<String, Integer> claims = new HashMap<>();
        for (Capabilities c : all) {
            if (c.message().target() != null) {
                claims.merge(c.message().target(), 1, Integer::sum);
            }
        }
        return all.stream().map(c -> c.message().target() == null || claims.get(c.message().target()) == 1 ? c
                : new Capabilities(c.deviceId(), c.deviceName(), c.category(), c.homeAssistantName(), c.link(),
                        c.read(), c.command(), new Message(Status.NOT_SUPPORTED, null, null, "AMBIGUOUS",
                                "AMBIGUOUS_LINK", alternatives(c.category()))))
                .toList();
    }

    static Capabilities of(Device d, HaDevice ha, String link, LinkInfo info, Context ctx) {
        String category = category(d);
        Set<String> readChannels = new LinkedHashSet<>();
        if (ha != null) {
            readChannels.add("HOME_ASSISTANT");
        }
        for (String p : ctx.protocols().getOrDefault(d.id(), Set.of())) {
            String channel = READ_PROTOCOLS.get(p);
            if (channel != null) {
                readChannels.add(channel);
            }
        }
        Read read = new Read(readChannels.isEmpty() ? Status.NOT_SUPPORTED : Status.SUPPORTED,
                List.copyOf(readChannels));

        Command command;
        List<String> commandDomains = ha == null ? List.of()
                : ha.domains().stream().filter(COMMAND_DOMAINS::contains).sorted().toList();
        if (!commandDomains.isEmpty()) {
            command = new Command(Status.SUPPORTED, List.of("HOME_ASSISTANT"), commandDomains, false,
                    "EXECUTION_NOT_ENABLED", List.of());
        } else {
            command = new Command(Status.NOT_SUPPORTED, List.of(), List.of(), false,
                    !ctx.homeAssistantSeen() ? "NO_HOME_ASSISTANT"
                            : ha == null ? "NOT_IN_HOME_ASSISTANT" : "NO_CONTROLLABLE_ENTITIES",
                    ha == null ? List.of("ADD_TO_HOME_ASSISTANT") : List.of());
        }

        Message message;
        if (ha != null && ha.notifyService() != null && ha.notifyEvidence() == null) {
            // a target that Home Assistant does not tie to the device (older agent): never used
            message = new Message(Status.NOT_SUPPORTED, null, null, link, "NOTIFY_NOT_ATTRIBUTED",
                    alternatives(category));
        } else if (ha != null && ha.notifyService() != null) {
            message = ctx.messagesEnabled()
                    ? new Message(Status.SUPPORTED, CHANNEL_HA_NOTIFY, ha.notifyService(), link, null, List.of())
                    : new Message(Status.DISABLED, CHANNEL_HA_NOTIFY, ha.notifyService(), link,
                            "MESSAGES_DISABLED_ON_AGENT", List.of("ENABLE_ON_AGENT", "OWNER_NOTIFICATION"));
        } else {
            String reason = !ctx.homeAssistantSeen() ? "NO_HOME_ASSISTANT"
                    : ha == null ? "NOT_IN_HOME_ASSISTANT" : "NO_NOTIFY_SERVICE";
            message = new Message(Status.NOT_SUPPORTED, null, null, link, reason, alternatives(category));
        }
        return new Capabilities(d.id(), name(d), category, ha == null ? null : ha.name(), info, read, command,
                message);
    }

    /** Link not verified (probable, by name, suspended, ambiguous): shown, no command or message. */
    private static Capabilities unverified(Device d, String haName, String link, LinkInfo info, String reason,
            Context ctx) {
        String category = category(d);
        Capabilities plain = of(d, null, null, info, ctx);
        return new Capabilities(d.id(), name(d), category, haName, info, plain.read(),
                new Command(Status.NOT_SUPPORTED, List.of(), List.of(), false, reason, List.of()),
                new Message(Status.NOT_SUPPORTED, null, null, link, reason, alternatives(category)));
    }

    /** What the user can do instead, by kind of device (never a simulated delivery). */
    static List<String> alternatives(String category) {
        return switch (category) {
            case "SMART_TV" -> List.of("HOME_ASSISTANT_TV", "OWNER_NOTIFICATION");
            case "SMARTPHONE", "TABLET" -> List.of("HOME_ASSISTANT_COMPANION", "OWNER_NOTIFICATION");
            case "SMART_SPEAKER" -> List.of("HOME_ASSISTANT_TTS", "OWNER_NOTIFICATION");
            case "LAPTOP", "DESKTOP" -> List.of("HOME_ASSISTANT_COMPANION", "OWNER_NOTIFICATION");
            default -> List.of("OWNER_NOTIFICATION");
        };
    }

    /**
     * Devices of Home Assistant without MAC (phones of the Companion app, for example) are bound
     * by name only when exactly one device of the home has that name and it has no MAC link: the
     * link is shown as "by name" so that the user can check it.
     */
    static Map<UUID, HaDevice> nameLinks(List<Device> devices, List<HaDevice> haDevices, Map<UUID, HaDevice> byMac,
            Set<UUID> ambiguous) {
        Map<String, List<HaDevice>> ha = new HashMap<>();
        for (HaDevice h : haDevices) {
            String s = slug(h.name());
            if (h.macs().isEmpty() && !s.isEmpty()) {
                ha.computeIfAbsent(s, k -> new ArrayList<>()).add(h);
            }
        }
        Map<String, List<UUID>> local = new HashMap<>();
        for (Device d : devices) {
            if (byMac.containsKey(d.id()) || ambiguous.contains(d.id())) {
                continue;
            }
            Set<String> names = new LinkedHashSet<>();
            names.add(slug(d.customName()));
            names.add(slug(d.hostname()));
            names.remove("");
            for (String s : names) {
                local.computeIfAbsent(s, k -> new ArrayList<>()).add(d.id());
            }
        }
        Map<UUID, HaDevice> out = new HashMap<>();
        ha.forEach((s, list) -> {
            List<UUID> ids = local.getOrDefault(s, List.of());
            if (list.size() == 1 && ids.size() == 1) {
                out.putIfAbsent(ids.get(0), list.get(0));
            }
        });
        return out;
    }

    /** Lower-case ASCII, other characters as "_" (as the slugify of Home Assistant). */
    static String slug(String s) {
        if (s == null) {
            return "";
        }
        String ascii = Normalizer.normalize(s, Normalizer.Form.NFKD).replaceAll("\\p{M}", "");
        return ascii.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_").replaceAll("^_+|_+$", "");
    }

    static String category(Device d) {
        String c = d.manualCategory() != null ? d.manualCategory() : d.detectedCategory();
        return c == null ? "UNKNOWN_DEVICE" : c;
    }

    static String name(Device d) {
        for (String s : new String[] { d.customName(), d.hostname(), d.model(), d.currentIp(), d.mac() }) {
            if (s != null && !s.isBlank()) {
                return s.length() > 255 ? s.substring(0, 255) : s;
            }
        }
        return d.id().toString();
    }
}
