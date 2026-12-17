import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

/** What SHSC can really do with a device (M25, ADR-084): nothing is declared without evidence. */
export type CapabilityStatus = 'SUPPORTED' | 'DISABLED' | 'NOT_SUPPORTED';

export interface DeviceCapabilities {
  deviceId: string;
  deviceName: string;
  category: string;
  homeAssistantName: string | null;
  /** Link to Home Assistant kept across scans (ADR-086); null when there is none. */
  link: LinkInfo | null;
  read: { status: CapabilityStatus; channels: string[] };
  command: {
    status: CapabilityStatus;
    channels: string[];
    domains: string[];
    /** Commands are detected; their execution is not enabled in this version. */
    executable: boolean;
    reason: string | null;
    alternatives: string[];
  };
  message: {
    status: CapabilityStatus;
    channel: string | null;
    /** Notify service of Home Assistant. */
    target: string | null;
    /** Kind of the link: MAC, IP, USER (verified when the link is), NAME or AMBIGUOUS (never used). */
    link: string | null;
    reason: string | null;
    alternatives: string[];
  };
}

export type MessageStatus = 'QUEUED' | 'DISPATCHED' | 'SENT' | 'FAILED' | 'EXPIRED';

export interface DeviceMessage {
  id: string;
  deviceId: string | null;
  deviceName: string;
  broadcastId: string | null;
  channel: string;
  target: string;
  title: string | null;
  message: string;
  status: MessageStatus;
  errorCode: string | null;
  createdAt: string;
  completedAt: string | null;
}

export interface BroadcastPreview {
  recipients: DeviceCapabilities[];
  excluded: DeviceCapabilities[];
  previewToken: string;
  title: string | null;
  message: string;
}

export type LinkStatus = 'VERIFIED' | 'PROBABLE' | 'UNVERIFIED' | 'SUSPENDED' | 'REVOKED';

export interface LinkInfo {
  id: string;
  haDeviceId: string;
  kind: 'MAC' | 'IP' | 'NAME' | 'USER';
  source: 'AUTOMATIC' | 'USER';
  status: LinkStatus;
  reason: string | null;
  /** MAC or IP that proved the link. */
  evidence: string | null;
  originScanId: string | null;
  lastScanId: string | null;
  verifiedAt: string | null;
  updatedAt: string;
}

export interface DeviceLinks {
  links: (LinkInfo & { deviceId: string; haName: string | null; createdAt: string })[];
  homeAssistantDevices: { haDeviceId: string; name: string | null }[];
}

@Injectable({ providedIn: 'root' })
export class ControlApi {
  private readonly http = inject(HttpClient);

  capabilities(homeId: string): Observable<DeviceCapabilities[]> {
    return this.http.get<DeviceCapabilities[]>(`/api/v1/homes/${encodeURIComponent(homeId)}/device-capabilities`);
  }

  /** Message shown on one device; confirm must be true (explicit confirmation of the user). */
  send(deviceId: string, title: string, message: string, confirm: boolean): Observable<DeviceMessage> {
    return this.http.post<DeviceMessage>(`/api/v1/devices/${encodeURIComponent(deviceId)}/messages`,
      { title: title || null, message, confirm });
  }

  preview(homeId: string, title: string, message: string): Observable<BroadcastPreview> {
    return this.http.post<BroadcastPreview>(`/api/v1/homes/${encodeURIComponent(homeId)}/messages/preview`,
      { title: title || null, message });
  }

  broadcast(homeId: string, title: string, message: string, previewToken: string, confirm: boolean)
    : Observable<{ broadcastId: string; messages: DeviceMessage[] }> {
    return this.http.post<{ broadcastId: string; messages: DeviceMessage[] }>(
      `/api/v1/homes/${encodeURIComponent(homeId)}/messages/broadcast`,
      { title: title || null, message, previewToken, confirm });
  }

  links(homeId: string): Observable<DeviceLinks> {
    return this.http.get<DeviceLinks>(`/api/v1/homes/${encodeURIComponent(homeId)}/device-links`);
  }

  /** The user confirms or revokes a link; confirm must be true (explicit confirmation). */
  linkAction(linkId: string, action: 'confirm' | 'revoke', confirm: boolean): Observable<LinkInfo> {
    return this.http.post<LinkInfo>(`/api/v1/device-links/${encodeURIComponent(linkId)}/${action}`, { confirm });
  }

  /** The user links the device to another device of Home Assistant. */
  correctLink(deviceId: string, haDeviceId: string, confirm: boolean): Observable<LinkInfo> {
    return this.http.put<LinkInfo>(`/api/v1/devices/${encodeURIComponent(deviceId)}/home-assistant-link`,
      { haDeviceId, confirm });
  }

  history(homeId: string): Observable<DeviceMessage[]> {
    return this.http.get<DeviceMessage[]>(`/api/v1/homes/${encodeURIComponent(homeId)}/messages`);
  }
}
