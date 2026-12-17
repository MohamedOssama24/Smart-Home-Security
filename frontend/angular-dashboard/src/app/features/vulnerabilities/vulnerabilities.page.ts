import { ChangeDetectionStrategy, Component, OnInit, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TranslocoPipe } from '@jsverse/transloco';
import { firstValueFrom } from 'rxjs';
import { ApiProblem, toApiProblem } from '../../core/api/api-error';
import { FindingsApi, HomeVulnerability, VulnerabilityExclusion } from '../../core/findings/findings.api';
import { LocalizedDatePipe } from '../../core/i18n/localized-date.pipe';

const SEVERITY_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

/**
 * Known vulnerabilities (CVE) of the home (Milestone 12, M21): every CVE matched to a device by
 * the security analysis, from the service banners or from the device model and firmware. Confirmed
 * CVEs first, by priority (CVSS + KEV + EPSS); the CVEs to verify are listed apart (they do not
 * count in the score), and so are the CVEs excluded for one device.
 */
@Component({
  selector: 'app-vulnerabilities-page',
  imports: [RouterLink, TranslocoPipe, LocalizedDatePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <p><a [routerLink]="['/homes', homeId()]">← {{ 'risk.backToHome' | transloco }}</a></p>
    <section class="card wide">
      <h1>{{ 'vulnerabilities.title' | transloco }}</h1>
      <p class="muted">{{ 'vulnerabilities.description' | transloco }}</p>
      @if (problem(); as p) {
        <div class="alert error" role="alert">{{ p.messageKey | transloco }}</div>
      }
      @if (all(); as list) {
        @if (list.length === 0) {
          <p class="muted" data-testid="no-cves">{{ 'vulnerabilities.none' | transloco }}</p>
        } @else {
          <div class="actions">
            <label><input type="checkbox" [checked]="kevOnly()" (change)="kevOnly.set($any($event.target).checked)"
                          data-testid="kev-only" /> {{ 'vulnerabilities.kevOnly' | transloco }}</label>
            <label>{{ 'findings.filter.severity' | transloco }}
              <select [value]="severity()" (change)="severity.set($any($event.target).value)" data-testid="severity">
                <option value="">{{ 'findings.filter.all' | transloco }}</option>
                @for (s of severities; track s) {
                  <option [value]="s">{{ 'findings.severity.' + s | transloco }}</option>
                }
              </select>
            </label>
            <label>{{ 'findings.priority.label' | transloco }}
              <select [value]="priority()" (change)="priority.set($any($event.target).value)" data-testid="priority-filter">
                <option value="">{{ 'findings.filter.all' | transloco }}</option>
                @for (p of priorities; track p) {
                  <option [value]="p">{{ p }} · {{ 'findings.priority.' + p | transloco }}</option>
                }
              </select>
            </label>
            <label>{{ 'vulnerabilities.source' | transloco }}
              <select [value]="source()" (change)="source.set($any($event.target).value)" data-testid="source-filter">
                <option value="">{{ 'findings.filter.all' | transloco }}</option>
                <option value="SERVICE">{{ 'findings.source.SERVICE' | transloco }}</option>
                <option value="DEVICE">{{ 'findings.source.DEVICE' | transloco }}</option>
              </select>
            </label>
            <span class="muted small" data-testid="count">{{ 'vulnerabilities.count' | transloco: { shown: confirmed().length + toVerify().length, total: list.length } }}</span>
          </div>
          @for (g of groups(); track g.id) {
            <h2 [attr.data-testid]="'title-' + g.id">{{ g.titleKey | transloco }}</h2>
            @if (g.noteKey) { <p class="muted small">{{ g.noteKey | transloco }}</p> }
            @if (g.list.length === 0) {
              <p class="muted small" [attr.data-testid]="'empty-' + g.id">{{ 'findings.empty' | transloco }}</p>
            } @else {
              <table class="list" [attr.data-testid]="'cves-' + g.id">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>{{ 'findings.priority.label' | transloco }}</th>
                    <th>{{ 'findings.filter.severity' | transloco }}</th>
                    <th>{{ 'vulnerabilities.product' | transloco }}</th>
                    <th>{{ 'vulnerabilities.device' | transloco }}</th>
                    <th>{{ 'vulnerabilities.match' | transloco }}</th>
                    <th>{{ 'findings.filter.status' | transloco }}</th>
                  </tr>
                </thead>
                <tbody>
                  @for (v of g.list; track v.findingId + v.cveId) {
                    <tr>
                      <td>
                        <a [href]="'https://nvd.nist.gov/vuln/detail/' + v.cveId" target="_blank" rel="noopener noreferrer">{{ v.cveId }}</a>
                        @if (v.kev) {
                          <div><span class="badge err" data-testid="kev">{{ 'findings.kev' | transloco }}</span></div>
                        }
                        <div class="small muted" data-testid="cwe">{{ cweKey(v) | transloco }}</div>
                      </td>
                      <td>
                        <span class="badge" [class.err]="v.priority.level === 'P1'" [class.warn]="v.priority.level === 'P2'"
                              data-testid="priority">{{ v.priority.level }}</span>
                        <div class="small">{{ 'findings.priority.' + v.priority.level | transloco }} ({{ v.priority.score }})</div>
                        @if (v.priority.indicative) { <div class="small muted">{{ 'findings.priority.indicative' | transloco }}</div> }
                      </td>
                      <td>
                        @if (v.severity) {
                          <span class="badge" [class.err]="v.severity === 'CRITICAL' || v.severity === 'HIGH'"
                                [class.warn]="v.severity === 'MEDIUM'">{{ 'findings.severity.' + v.severity | transloco }}</span>
                        }
                        @if (v.cvssScore !== null) { <div class="small">CVSS {{ v.cvssScore }}</div> }
                        @if (v.epssScore !== null) { <div class="small muted">EPSS {{ percent(v.epssScore) }}</div> }
                      </td>
                      <td>{{ v.product }} {{ v.version }}
                        <div class="small muted">{{ 'findings.source.' + v.source | transloco }}</div>
                        @if (v.supportUrl) {
                          <div class="small"><a [href]="v.supportUrl" target="_blank" rel="noopener noreferrer" data-testid="vendor-link">{{ 'findings.remediation.vendorLink' | transloco: { vendor: v.vendorName } }}</a></div>
                        }
                      </td>
                      <td>{{ v.device.name || v.device.ip }}
                        @if (v.device.name && v.device.ip) { <div class="small muted">{{ v.device.ip }}</div> }
                      </td>
                      <td class="small">{{ 'findings.match.' + v.matchQuality | transloco }}
                        @if (v.verificationReason) {
                          <div class="muted" data-testid="reason">{{ 'findings.verification.reason.' + v.verificationReason | transloco }}</div>
                        }
                      </td>
                      <td>{{ 'findings.status.' + v.findingStatus | transloco }}
                        @if (v.excluded) { <div><span class="badge">{{ 'findings.exclusion.excludedBadge' | transloco }}</span></div> }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            }
          }
          <p class="muted small">{{ 'findings.cveNote' | transloco }}</p>
          <p class="muted small">{{ 'findings.priority.explanation' | transloco }}</p>
          <p class="muted small">{{ 'vulnerabilities.limit' | transloco }}</p>
        }
      }
      @if (exclusions(); as xs) {
        <h2 data-testid="title-excluded">{{ 'findings.exclusion.excludedTitle' | transloco }}</h2>
        <p class="muted small">{{ 'findings.exclusion.excludedNote' | transloco }}</p>
        @if (xs.length === 0) {
          <p class="muted small" data-testid="no-exclusions">{{ 'findings.exclusion.none' | transloco }}</p>
        } @else {
          <table class="list" data-testid="exclusions">
            <tbody>
              @for (x of xs; track x.id) {
                <tr>
                  <td><code>{{ x.cveId }}</code></td>
                  <td>{{ x.device.name || x.device.ip }}</td>
                  <td>{{ 'findings.exclusion.reasons.' + x.reason | transloco }}
                    <div class="small muted">{{ x.note }}</div></td>
                  <td class="small">{{ 'findings.exclusion.excludedOn' | transloco: { date: (x.createdAt | appDate: 'short') } }}
                    @if (x.matchedVersion) { · {{ x.matchedVersion }} }</td>
                </tr>
              }
            </tbody>
          </table>
        }
      }
      <p><a [routerLink]="['/homes', homeId(), 'findings']">{{ 'risk.toFindings' | transloco }} →</a></p>
    </section>
  `,
})
export class VulnerabilitiesPage implements OnInit {
  /** Route parameter (component input binding). */
  readonly homeId = input.required<string>({ alias: 'id' });
  private readonly api = inject(FindingsApi);
  protected readonly severities = Object.keys(SEVERITY_ORDER);
  protected readonly priorities = ['P1', 'P2', 'P3', 'P4'];

  readonly all = signal<HomeVulnerability[] | null>(null);
  readonly exclusions = signal<VulnerabilityExclusion[] | null>(null);
  readonly problem = signal<ApiProblem | null>(null);
  readonly kevOnly = signal(false);
  readonly severity = signal('');
  readonly priority = signal('');
  readonly source = signal('');

  /** Filtered, by priority (KEV and CVSS first), then CVE. */
  private readonly shown = computed(() =>
    (this.all() ?? [])
      .filter((v) => !this.kevOnly() || v.kev)
      .filter((v) => !this.severity() || v.severity === this.severity())
      .filter((v) => !this.priority() || v.priority.level === this.priority())
      .filter((v) => !this.source() || v.source === this.source())
      .sort(
        (a, b) =>
          b.priority.score - a.priority.score ||
          Number(b.kev) - Number(a.kev) ||
          (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
          (SEVERITY_ORDER[a.severity ?? ''] ?? 9) - (SEVERITY_ORDER[b.severity ?? ''] ?? 9) ||
          a.cveId.localeCompare(b.cveId),
      ),
  );

  readonly confirmed = computed(() => this.shown().filter((v) => v.verification === 'CONFIRMED'));
  readonly toVerify = computed(() => this.shown().filter((v) => v.verification !== 'CONFIRMED'));

  readonly groups = computed(() => [
    { id: 'confirmed', titleKey: 'findings.verification.confirmedTitle', noteKey: null, list: this.confirmed() },
    { id: 'to-verify', titleKey: 'findings.verification.toVerifyTitle', noteKey: 'findings.verification.toVerifyNote',
      list: this.toVerify() },
  ]);

  async ngOnInit(): Promise<void> {
    try {
      this.all.set(await firstValueFrom(this.api.homeVulnerabilities(this.homeId())));
      this.exclusions.set(await firstValueFrom(this.api.homeExclusions(this.homeId())));
    } catch (e) {
      this.problem.set(toApiProblem(e));
    }
  }

  protected percent(value: number): string {
    return `${(value * 100).toFixed(1)}%`;
  }

  protected cweKey(v: HomeVulnerability): string {
    const known = (v.cwe ?? []).find((w) => /^CWE-\d+$/.test(w));
    return known ? 'findings.cwe.' + known : 'findings.cwe.other';
  }
}
