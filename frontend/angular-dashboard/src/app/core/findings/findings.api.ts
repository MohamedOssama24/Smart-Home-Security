import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export const FINDING_STATUSES = ['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'] as const;
export const FINDING_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
export const FINDING_TYPES = [
  'CONFIRMED_VULNERABILITY', 'VULNERABILITY_TO_VERIFY', 'POTENTIAL_RISK', 'SUSPICIOUS_CONFIGURATION',
  'UNVERIFIED_INFORMATION',
] as const;
/** M21: reasons to exclude one CVE of one device. */
export const EXCLUSION_REASONS = ['FALSE_POSITIVE', 'VENDOR_PATCHED', 'NOT_APPLICABLE', 'MITIGATED', 'ACCEPTED_RISK'] as const;
export type ExclusionReason = (typeof EXCLUSION_REASONS)[number];
/** Statuses a user can set (RESOLVED is set only by a scan). */
export const TRIAGE_STATUSES = ['OPEN', 'ACKNOWLEDGED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'] as const;

export type FindingStatus = (typeof FINDING_STATUSES)[number];
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];
export type FindingType = (typeof FINDING_TYPES)[number];

/**
 * A security finding of a home (docs/19-SECURITY-ANALYSIS.md). Title and recommendation are
 * i18n keys with their parameters: the backend never sends free text to display.
 */
export interface Finding {
  id: string;
  homeId: string;
  device: { id: string; name: string | null; ip: string | null; category: string | null };
  ruleId: string;
  ruleVersion: number;
  titleKey: string;
  recommendationKey: string;
  params: Record<string, unknown>;
  severity: FindingSeverity;
  type: FindingType;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  source: string;
  protocol: string | null;
  port: number | null;
  cveId: string | null;
  status: FindingStatus;
  statusReason: string | null;
  statusChangedAt: string | null;
  firstDetectedAt: string;
  lastDetectedAt: string;
  resolvedAt: string | null;
  lastScanId: string | null;
  /** M21: priority of a finding about one CVE (null otherwise). */
  priority: Priority | null;
  /** M21: concrete remediation with the vendor's page (curated list). */
  remediation: Remediation | null;
  /** M21: dismissed by the exclusion of its CVE: change it by reinstating the CVE. */
  excludedByCve: boolean;
}

/** CVSS + KEV + EPSS (M21): orders the work, never changes the score. */
export interface Priority {
  score: number;
  level: 'P1' | 'P2' | 'P3' | 'P4';
  indicative: boolean;
  cvssMissing: boolean;
  epssMissing: boolean;
}

export interface Remediation {
  type: 'UPDATE_FIRMWARE' | 'DISABLE_SERVICE' | 'ISOLATE_DEVICE' | 'CHECK_VENDOR';
  fixedVersion: string | null;
  fixedAfter: boolean;
  vendorName: string | null;
  supportUrl: string | null;
}

export type Verification = 'CONFIRMED' | 'TO_VERIFY';
export type CveSource = 'SERVICE' | 'DEVICE';

export interface FindingEvidence {
  scanId: string | null;
  type: string;
  data: Record<string, unknown>;
  collectedAt: string;
}

/** A CVE linked to the finding, with how it matched the declared product. */
export interface MatchedCve {
  cveId: string;
  matchQuality: 'EXACT_VERSION' | 'VERSION_RANGE' | 'PRODUCT_ONLY';
  matchedCpe: string | null;
  product: string | null;
  version: string | null;
  severity: string | null;
  cvssScore: number | null;
  cvssVersion: string | null;
  description: string | null;
  kev: boolean;
  kevDateAdded: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  source: CveSource;
  verification: Verification;
  verificationReason: string | null;
  cwe: string[];
  priority: Priority;
  /** Active exclusion of this CVE on the device, if any. */
  exclusion: { id: string; reason: ExclusionReason; note: string; createdAt: string; matchedVersion: string | null } | null;
}

export interface FindingDetail {
  finding: Finding;
  evidence: FindingEvidence[];
  vulnerabilities: MatchedCve[];
  matchedCves: number;
}

export interface FindingFilter {
  status?: string;
  severity?: string;
  type?: string;
}

/** A CVE matched to a device of the home (GET /homes/{id}/vulnerabilities). */
export interface HomeVulnerability {
  cveId: string;
  severity: string | null;
  cvssScore: number | null;
  kev: boolean;
  epssScore: number | null;
  matchQuality: MatchedCve['matchQuality'];
  product: string | null;
  version: string | null;
  device: { id: string; name: string | null; ip: string | null; category: string | null };
  findingId: string;
  findingStatus: string;
  findingType: string;
  source: CveSource;
  verification: Verification;
  verificationReason: string | null;
  cwe: string[];
  priority: Priority;
  excluded: boolean;
  vendorName: string | null;
  supportUrl: string | null;
}

/** One exclusion period of a CVE on a device (M21); revokeReason USER or VERSION_CHANGED. */
export interface VulnerabilityExclusion {
  id: string;
  homeId: string;
  device: { id: string; name: string | null; ip: string | null };
  cveId: string;
  reason: ExclusionReason;
  note: string;
  matchedSource: CveSource;
  matchedProduct: string | null;
  matchedVersion: string | null;
  createdBy: string;
  createdAt: string;
  active: boolean;
  revokedAt: string | null;
  revokedBy: string | null;
  revokeReason: 'USER' | 'VERSION_CHANGED' | null;
  revokeNote: string | null;
  newVersion: string | null;
}

@Injectable({ providedIn: 'root' })
export class FindingsApi {
  private readonly http = inject(HttpClient);

  list(homeId: string, filter: FindingFilter = {}): Observable<Finding[]> {
    let params = new HttpParams();
    for (const [key, value] of Object.entries(filter)) {
      if (value) {
        params = params.set(key, value);
      }
    }
    return this.http.get<Finding[]>(`/api/v1/homes/${encodeURIComponent(homeId)}/findings`, { params });
  }

  get(id: string): Observable<FindingDetail> {
    return this.http.get<FindingDetail>(`/api/v1/findings/${encodeURIComponent(id)}`);
  }

  /** Reason mandatory except when reopening (OPEN). */
  changeStatus(id: string, status: string, reason: string | null): Observable<FindingDetail> {
    return this.http.patch<FindingDetail>(`/api/v1/findings/${encodeURIComponent(id)}/status`, { status, reason });
  }

  /** CVEs matched to the devices of the home, non-resolved findings only (at most 500). */
  homeVulnerabilities(homeId: string): Observable<HomeVulnerability[]> {
    return this.http.get<HomeVulnerability[]>(`/api/v1/homes/${encodeURIComponent(homeId)}/vulnerabilities`);
  }

  /** M21: excludes one CVE of one device (reason and note mandatory, audited). */
  excludeCve(deviceId: string, cveId: string, reason: ExclusionReason, note: string): Observable<VulnerabilityExclusion> {
    return this.http.post<VulnerabilityExclusion>(this.cvePath(deviceId, cveId) + '/exclusion', { reason, note });
  }

  /** M21: reinstates an excluded CVE (note mandatory): the findings it had dismissed reopen. */
  reinstateCve(deviceId: string, cveId: string, note: string): Observable<VulnerabilityExclusion> {
    return this.http.post<VulnerabilityExclusion>(this.cvePath(deviceId, cveId) + '/exclusion/revoke', { note });
  }

  /** M21: every exclusion period of a CVE on a device, most recent first. */
  exclusionHistory(deviceId: string, cveId: string): Observable<VulnerabilityExclusion[]> {
    return this.http.get<VulnerabilityExclusion[]>(this.cvePath(deviceId, cveId) + '/exclusions');
  }

  /** M21: exclusions of the home (active ones by default). */
  homeExclusions(homeId: string, active = true): Observable<VulnerabilityExclusion[]> {
    return this.http.get<VulnerabilityExclusion[]>(
      `/api/v1/homes/${encodeURIComponent(homeId)}/vulnerability-exclusions`,
      { params: new HttpParams().set('active', String(active)) },
    );
  }

  private cvePath(deviceId: string, cveId: string): string {
    return `/api/v1/devices/${encodeURIComponent(deviceId)}/vulnerabilities/${encodeURIComponent(cveId)}`;
  }
}
