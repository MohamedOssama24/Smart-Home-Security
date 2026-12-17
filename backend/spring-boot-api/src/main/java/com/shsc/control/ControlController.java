package com.shsc.control;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.shsc.agents.auth.AgentPrincipal;
import com.shsc.control.ControlRepository.Message;
import com.shsc.control.ControlService.Broadcast;
import com.shsc.control.ControlService.Preview;
import com.shsc.control.DeviceCapabilities.Capabilities;
import com.shsc.shared.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Device interaction, M25 part 1 (docs/05-API.md §Device control, ADR-084): capabilities of the
 * devices, messages shown on the devices that support them, history. Messages to devices are not
 * notifications to the owner (those are the alerts).
 */
@RestController
public class ControlController {

    public record MessageRequest(@Size(max = 200) String title, @NotNull @Size(max = 2000) String message,
            boolean confirm) {
    }

    public record PreviewRequest(@Size(max = 200) String title, @NotNull @Size(max = 2000) String message) {
    }

    public record BroadcastRequest(@Size(max = 200) String title, @NotNull @Size(max = 2000) String message,
            @NotNull @Size(max = 128) String previewToken, boolean confirm) {
    }

    public record MessageResponse(UUID id, UUID deviceId, String deviceName, UUID broadcastId, String channel,
            String target, String title, String message, String status, String errorCode, Instant createdAt,
            Instant completedAt) {
        static MessageResponse of(Message m) {
            return new MessageResponse(m.id(), m.deviceId(), m.deviceName(), m.broadcastId(), m.channel(), m.target(),
                    m.title(), m.body(), m.status(), m.errorCode(), m.createdAt(), m.completedAt());
        }
    }

    public record BroadcastResponse(UUID broadcastId, List<MessageResponse> messages) {
    }

    public record ResultRequest(@NotNull @Pattern(regexp = "SENT|FAILED") String status,
            @Pattern(regexp = "[A-Z_]{1,40}") String errorCode) {
    }

    private final ControlService service;

    public ControlController(ControlService service) {
        this.service = service;
    }

    @GetMapping("/api/v1/homes/{homeId}/device-capabilities")
    public List<Capabilities> capabilities(@PathVariable UUID homeId) {
        return service.capabilities(homeId);
    }

    @GetMapping("/api/v1/devices/{deviceId}/capabilities")
    public Capabilities deviceCapabilities(@PathVariable UUID deviceId) {
        return service.deviceCapabilities(deviceId);
    }

    @PostMapping("/api/v1/devices/{deviceId}/messages")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public MessageResponse send(@PathVariable UUID deviceId, @Valid @RequestBody MessageRequest request,
            HttpServletRequest http) {
        return MessageResponse.of(service.send(deviceId, request.title(), request.message(), request.confirm(),
                ClientInfo.from(http)));
    }

    @PostMapping("/api/v1/homes/{homeId}/messages/preview")
    public Preview preview(@PathVariable UUID homeId, @Valid @RequestBody PreviewRequest request) {
        return service.preview(homeId, request.title(), request.message());
    }

    @PostMapping("/api/v1/homes/{homeId}/messages/broadcast")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public BroadcastResponse broadcast(@PathVariable UUID homeId, @Valid @RequestBody BroadcastRequest request,
            HttpServletRequest http) {
        Broadcast b = service.broadcast(homeId, request.title(), request.message(), request.previewToken(),
                request.confirm(), ClientInfo.from(http));
        return new BroadcastResponse(b.broadcastId(), b.messages().stream().map(MessageResponse::of).toList());
    }

    @GetMapping("/api/v1/homes/{homeId}/messages")
    public List<MessageResponse> history(@PathVariable UUID homeId) {
        return service.history(homeId).stream().map(MessageResponse::of).toList();
    }

    /** The agent reports the outcome of a message job. */
    @PostMapping("/api/v1/agent/messages/{messageId}/result")
    public MessageResponse result(@AuthenticationPrincipal AgentPrincipal agent, @PathVariable UUID messageId,
            @Valid @RequestBody ResultRequest request) {
        return MessageResponse.of(service.result(agent, messageId, request.status(), request.errorCode()));
    }
}
