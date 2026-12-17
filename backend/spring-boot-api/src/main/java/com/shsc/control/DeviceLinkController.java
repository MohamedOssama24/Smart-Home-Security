package com.shsc.control;

import java.util.List;
import java.util.UUID;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.shsc.control.ControlRepository.DeviceLink;
import com.shsc.control.ControlRepository.LinkEvent;
import com.shsc.control.DeviceLinkService.Links;
import com.shsc.shared.web.ApiException;
import com.shsc.shared.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/**
 * Links between the devices of the home and the devices of Home Assistant (docs/05-API.md
 * §Device control, ADR-086): automatic, with their state and history; the user may confirm,
 * revoke or correct them. Every change asks for an explicit confirmation.
 */
@RestController
public class DeviceLinkController {

    public record ActionRequest(boolean confirm) {
    }

    public record CorrectRequest(@NotNull @Pattern(regexp = "[0-9a-zA-Z_-]{1,64}") String haDeviceId,
            boolean confirm) {
    }

    private final DeviceLinkService service;

    public DeviceLinkController(DeviceLinkService service) {
        this.service = service;
    }

    @GetMapping("/api/v1/homes/{homeId}/device-links")
    public Links links(@PathVariable UUID homeId) {
        return service.links(homeId);
    }

    @GetMapping("/api/v1/device-links/{linkId}/events")
    public List<LinkEvent> events(@PathVariable UUID linkId) {
        return service.events(linkId);
    }

    @PostMapping("/api/v1/device-links/{linkId}/confirm")
    public DeviceLink confirm(@PathVariable UUID linkId, @RequestBody ActionRequest request,
            HttpServletRequest http) {
        requireConfirmation(request.confirm());
        return service.confirm(linkId, ClientInfo.from(http));
    }

    @PostMapping("/api/v1/device-links/{linkId}/revoke")
    public DeviceLink revoke(@PathVariable UUID linkId, @RequestBody ActionRequest request,
            HttpServletRequest http) {
        requireConfirmation(request.confirm());
        return service.revoke(linkId, ClientInfo.from(http));
    }

    @PutMapping("/api/v1/devices/{deviceId}/home-assistant-link")
    public DeviceLink correct(@PathVariable UUID deviceId, @Valid @RequestBody CorrectRequest request,
            HttpServletRequest http) {
        requireConfirmation(request.confirm());
        return service.correct(deviceId, request.haDeviceId(), ClientInfo.from(http));
    }

    private static void requireConfirmation(boolean confirm) {
        if (!confirm) {
            throw ApiException.badRequest("CONFIRMATION_REQUIRED", "Confirm the change explicitly.");
        }
    }
}
