import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { HomeVulnerability, VulnerabilityExclusion } from '../../core/findings/findings.api';
import { nextRequest, settle } from '../../testing/http';
import { translocoTesting } from '../../testing/transloco-testing';
import { VulnerabilitiesPage } from './vulnerabilities.page';

// [MOCK] CVEs (CVE-2099-*: not real vulnerabilities)
const base: HomeVulnerability = {
  cveId: 'CVE-2099-0001', severity: 'MEDIUM', cvssScore: 5.3, kev: false, epssScore: 0.01, matchQuality: 'VERSION_RANGE',
  product: 'MOCK httpd', version: '2.4.1', device: { id: 'd1', name: 'mock-nas', ip: '192.168.60.20', category: 'NAS' },
  findingId: 'f1', findingStatus: 'OPEN', findingType: 'VULNERABILITY_TO_VERIFY', source: 'SERVICE',
  verification: 'TO_VERIFY', verificationReason: 'VERSION_NOT_RELIABLE', cwe: ['CWE-79'],
  priority: { score: 37, level: 'P3', indicative: true, cvssMissing: false, epssMissing: false },
  excluded: false, vendorName: null, supportUrl: null,
};
const CVES: HomeVulnerability[] = [
  base,
  { ...base, cveId: 'CVE-2099-0002', severity: 'CRITICAL', cvssScore: 9.8, findingId: 'f2', source: 'DEVICE',
    verification: 'CONFIRMED', verificationReason: null, findingType: 'CONFIRMED_VULNERABILITY',
    priority: { score: 64, level: 'P2', indicative: false, cvssMissing: false, epssMissing: false },
    vendorName: 'MOCK vendor', supportUrl: 'https://support.example.test/' },
  { ...base, cveId: 'CVE-2099-0003', severity: 'HIGH', cvssScore: 7.5, kev: true, findingId: 'f3',
    matchQuality: 'EXACT_VERSION', findingType: 'CONFIRMED_VULNERABILITY', findingStatus: 'ACKNOWLEDGED',
    verification: 'CONFIRMED', verificationReason: null,
    priority: { score: 70, level: 'P1', indicative: false, cvssMissing: false, epssMissing: false } },
];
const EXCLUDED: VulnerabilityExclusion[] = [{
  id: 'x1', homeId: 'h1', device: { id: 'd1', name: 'mock-nas', ip: '192.168.60.20' }, cveId: 'CVE-2099-0009',
  reason: 'VENDOR_PATCHED', note: 'MOCK: backport del produttore', matchedSource: 'DEVICE', matchedProduct: 'mock',
  matchedVersion: '1.0.0', createdBy: 'u1', createdAt: '2026-11-20T10:00:00Z', active: true, revokedAt: null,
  revokedBy: null, revokeReason: null, revokeNote: null, newVersion: null,
}];

describe('VulnerabilitiesPage', () => {
  async function setup(cves: HomeVulnerability[], excluded: VulnerabilityExclusion[] = []) {
    await TestBed.configureTestingModule({
      imports: [VulnerabilitiesPage, translocoTesting()],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(VulnerabilitiesPage);
    fixture.componentRef.setInput('id', 'h1');
    fixture.detectChanges();
    (await nextRequest(http, '/api/v1/homes/h1/vulnerabilities')).flush(cves);
    await settle();
    (await nextRequest(http, '/api/v1/homes/h1/vulnerability-exclusions?active=true')).flush(excluded);
    await settle();
    fixture.detectChanges();
    http.verify();
    return { fixture, page: fixture.nativeElement as HTMLElement };
  }

  const rows = (page: HTMLElement, group: string) =>
    [...page.querySelectorAll(`[data-testid="cves-${group}"] tbody tr`)].map((r) => r.querySelector('a')!.textContent!.trim());

  it('lists confirmed CVEs by priority, the ones to verify apart, the excluded ones; filters', async () => {
    const { fixture, page } = await setup(CVES, EXCLUDED);
    expect(rows(page, 'confirmed')).toEqual(['CVE-2099-0003', 'CVE-2099-0002']);
    expect(rows(page, 'to-verify')).toEqual(['CVE-2099-0001']);
    const first = page.querySelector('[data-testid="cves-confirmed"] tbody tr')!.textContent!;
    expect(first).toContain('Sfruttata attivamente');
    expect(first).toContain('versione esatta');
    expect(first).toContain('mock-nas');
    expect(first).toContain('Preso in carico');
    expect(first).toContain('P1');
    expect(page.querySelector('[data-testid="cves-confirmed"] a')!.getAttribute('rel')).toContain('noopener');
    const vendor = page.querySelector('[data-testid="vendor-link"]')!;
    expect(vendor.getAttribute('href')).toBe('https://support.example.test/');
    expect(vendor.getAttribute('rel')).toContain('noopener');
    const toVerify = page.querySelector('[data-testid="cves-to-verify"] tbody tr')!.textContent!;
    expect(toVerify).toContain('intestazione facilmente modificabile');
    expect(toVerify).toContain('cross-site scripting');
    expect(page.querySelector('[data-testid="exclusions"]')!.textContent).toContain('CVE-2099-0009');

    fixture.componentInstance.kevOnly.set(true);
    fixture.detectChanges();
    expect(rows(page, 'confirmed')).toEqual(['CVE-2099-0003']);
    fixture.componentInstance.kevOnly.set(false);
    fixture.componentInstance.source.set('DEVICE');
    fixture.detectChanges();
    expect(rows(page, 'confirmed')).toEqual(['CVE-2099-0002']);
    expect(page.querySelector('[data-testid="empty-to-verify"]')).not.toBeNull();
    fixture.componentInstance.source.set('');
    fixture.componentInstance.severity.set('CRITICAL');
    fixture.detectChanges();
    expect(page.querySelector('[data-testid="count"]')!.textContent).toContain('1 di 3');
  });

  it('says when no CVE is matched', async () => {
    const { page } = await setup([]);
    expect(page.querySelector('[data-testid="no-cves"]')).not.toBeNull();
    expect(page.querySelector('[data-testid="no-exclusions"]')).not.toBeNull();
  });
});
