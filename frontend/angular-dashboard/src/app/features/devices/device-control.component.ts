import { ChangeDetectionStrategy, Component, OnInit, inject, input, output, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { firstValueFrom } from 'rxjs';
import { ApiProblem, toApiProblem } from '../../core/api/api-error';
import { BroadcastPreview, ControlApi, DeviceCapabilities, DeviceMessage } from '../../core/control/control.api';
import { LocalizedDatePipe } from '../../core/i18n/localized-date.pipe';

const MAX_TITLE = 60;
const MAX_MESSAGE = 500;

/**
 * Interaction with one device (M25 part 1): what it supports (read, commands, messages) with the
 * evidence, and the message form only when the device really can show messages. Otherwise the
 * reason and the alternatives are shown: nothing is simulated.
 */
@Component({
  selector: 'app-device-interaction',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoPipe, LocalizedDatePipe],
  template: `
    @if (capabilities(); as c) {
      <h3>{{ 'control.title' | transloco }}</h3>
      <table class="list" data-testid="device-capabilities">
        <tbody>
          <tr>
            <th>{{ 'control.read' | transloco }}</th>
            <td><span class="badge" [class.ok]="c.read.status === 'SUPPORTED'">{{ 'control.status.' + c.read.status | transloco }}</span></td>
            <td class="small muted">
              @for (ch of c.read.channels; track ch) { <span class="badge">{{ 'control.channel.' + ch | transloco }}</span> }
              @if (c.read.channels.length === 0) { {{ 'control.readNone' | transloco }} }
            </td>
          </tr>
          <tr>
            <th>{{ 'control.command' | transloco }}</th>
            <td><span class="badge" [class.ok]="c.command.status === 'SUPPORTED'">{{ 'control.status.' + c.command.status | transloco }}</span></td>
            <td class="small muted">
              @if (c.command.status === 'SUPPORTED') {
                {{ 'control.commandVia' | transloco: { domains: c.command.domains.join(', ') } }}
                <br />{{ 'control.reason.EXECUTION_NOT_ENABLED' | transloco }}
              } @else {
                {{ 'control.reason.' + c.command.reason | transloco }}
              }
            </td>
          </tr>
          <tr>
            <th>{{ 'control.message' | transloco }}</th>
            <td><span class="badge" [class.ok]="c.message.status === 'SUPPORTED'" [class.warn]="c.message.status === 'DISABLED'"
                data-testid="message-status">{{ 'control.status.' + c.message.status | transloco }}</span></td>
            <td class="small muted">
              @if (c.message.target) {
                {{ 'control.messageVia' | transloco: { service: c.message.target.startsWith('notify.') ? c.message.target : 'notify.' + c.message.target } }}
              }
              @if (c.message.reason) { <br />{{ 'control.reason.' + c.message.reason | transloco }} }
            </td>
          </tr>
        </tbody>
      </table>

      <div class="card inner" data-testid="link-box">
        <strong>{{ 'control.link.title' | transloco }}</strong>
        @if (c.link; as l) {
          <p class="small" data-testid="link-state">
            <span class="badge" [class.ok]="l.status === 'VERIFIED'" [class.warn]="l.status === 'PROBABLE' || l.status === 'UNVERIFIED'"
              [class.err]="l.status === 'SUSPENDED'" data-testid="link-status">{{ 'control.link.status.' + l.status | transloco }}</span>
            {{ c.homeAssistantName ?? l.haDeviceId }} ·
            {{ 'control.link.kind.' + l.kind | transloco }}@if (l.evidence) { ({{ l.evidence }}) } ·
            {{ 'control.link.source.' + l.source | transloco }}
            @if (l.reason) { <br /><span data-testid="link-reason">{{ 'control.link.reason.' + l.reason | transloco }}</span> }
            <br /><span class="muted">{{ 'control.link.updated' | transloco }} {{ l.updatedAt | appDate: 'short' }}
            @if (l.verifiedAt) { · {{ 'control.link.verified' | transloco }} {{ l.verifiedAt | appDate: 'short' }} }</span>
          </p>
        } @else {
          <p class="small muted" data-testid="link-none">{{ 'control.link.none' | transloco }}</p>
        }
        @if (canManageLink()) {
          <label class="small"><input type="checkbox" [checked]="linkConfirmed()" (change)="linkConfirmed.set(!linkConfirmed())"
            data-testid="link-confirm-box" /> {{ 'control.link.confirmChange' | transloco }}</label>
          <div class="row">
            @if (c.link; as l) {
              @if (l.status !== 'VERIFIED' || l.source !== 'USER') {
                <button type="button" [disabled]="busy() || !linkConfirmed()" (click)="linkAction(l.id, 'confirm')"
                  data-testid="link-confirm">{{ 'control.link.confirm' | transloco }}</button>
              }
              <button type="button" class="secondary" [disabled]="busy() || !linkConfirmed()" (click)="linkAction(l.id, 'revoke')"
                data-testid="link-revoke">{{ 'control.link.revoke' | transloco }}</button>
            }
            <button type="button" class="secondary" [disabled]="busy()" (click)="loadChoices()"
              data-testid="link-correct">{{ 'control.link.correct' | transloco }}</button>
          </div>
          @if (choices(); as list) {
            <label class="small">{{ 'control.link.choose' | transloco }}
              <select #ch data-testid="link-choice">
                @for (h of list; track h.haDeviceId) { <option [value]="h.haDeviceId">{{ h.name ?? h.haDeviceId }}</option> }
              </select>
            </label>
            <button type="button" [disabled]="busy() || !linkConfirmed() || list.length === 0" (click)="correct(c.deviceId, ch.value)"
              data-testid="link-correct-save">{{ 'control.link.save' | transloco }}</button>
          }
        }
      </div>

      @if (c.message.status !== 'SUPPORTED') {
        <div class="alert" data-testid="message-unsupported">
          <strong>{{ 'control.cannotShow' | transloco }}</strong>
          <ul>
            @for (a of c.message.alternatives; track a) { <li>{{ 'control.alternative.' + a | transloco }}</li> }
          </ul>
        </div>
      } @else if (canSend()) {
        <form class="stack" data-testid="message-form" (submit)="$event.preventDefault(); send(c)">
          <label>{{ 'control.messageTitle' | transloco }}
            <input #t [maxLength]="maxTitle" [value]="title()" (input)="title.set(t.value)" />
          </label>
          <label>{{ 'control.messageText' | transloco }}
            <textarea #m rows="3" [maxLength]="maxMessage" [value]="text()" (input)="text.set(m.value)"
              data-testid="message-text"></textarea>
          </label>
          <span class="small muted">{{ text().length }}/{{ maxMessage }}</span>
          <label class="inline">
            <input type="checkbox" [checked]="confirmed()" (change)="confirmed.set(!confirmed())" data-testid="message-confirm" />
            {{ 'control.confirmOne' | transloco: { device: c.deviceName } }}
          </label>
          <button type="submit" [disabled]="busy() || !confirmed() || text().trim().length === 0"
            data-testid="message-send">{{ 'control.send' | transloco }}</button>
        </form>
      }
      @if (problem(); as p) { <div class="alert error" role="alert">{{ p.messageKey | transloco }}</div> }
      @if (last(); as l) {
        <p class="alert" data-testid="message-queued">{{ 'control.queued' | transloco: { device: l.deviceName } }}</p>
      }
      <p class="muted small">{{ 'control.ownerNotificationsNote' | transloco }}</p>
    }
  `,
})
export class DeviceInteractionComponent {
  private readonly api = inject(ControlApi);

  readonly capabilities = input<DeviceCapabilities | null>(null);
  readonly canSend = input(false);
  /** device:classify: confirm, revoke or correct the link to Home Assistant (ADR-086). */
  readonly canManageLink = input(false);
  readonly homeId = input<string | null>(null);
  readonly sent = output<DeviceMessage>();
  readonly linkChanged = output<void>();
  readonly linkConfirmed = signal(false);
  readonly choices = signal<{ haDeviceId: string; name: string | null }[] | null>(null);

  readonly maxTitle = MAX_TITLE;
  readonly maxMessage = MAX_MESSAGE;
  readonly title = signal('');
  readonly text = signal('');
  readonly confirmed = signal(false);
  readonly busy = signal(false);
  readonly problem = signal<ApiProblem | null>(null);
  readonly last = signal<DeviceMessage | null>(null);

  async linkAction(linkId: string, action: 'confirm' | 'revoke'): Promise<void> {
    await this.changeLink(() => firstValueFrom(this.api.linkAction(linkId, action, this.linkConfirmed())));
  }

  async correct(deviceId: string, haDeviceId: string): Promise<void> {
    await this.changeLink(() => firstValueFrom(this.api.correctLink(deviceId, haDeviceId, this.linkConfirmed())));
  }

  /** Devices of Home Assistant of the last inventory, to correct the link. */
  async loadChoices(): Promise<void> {
    const home = this.homeId();
    if (!home) {
      return;
    }
    try {
      this.choices.set((await firstValueFrom(this.api.links(home))).homeAssistantDevices);
    } catch (error) {
      this.problem.set(toApiProblem(error));
    }
  }

  private async changeLink(call: () => Promise<unknown>): Promise<void> {
    this.busy.set(true);
    this.problem.set(null);
    try {
      await call();
      this.linkConfirmed.set(false);
      this.choices.set(null);
      this.linkChanged.emit();
    } catch (error) {
      this.problem.set(toApiProblem(error));
    } finally {
      this.busy.set(false);
    }
  }

  async send(c: DeviceCapabilities): Promise<void> {
    this.busy.set(true);
    this.problem.set(null);
    try {
      const m = await firstValueFrom(this.api.send(c.deviceId, this.title().trim(), this.text().trim(), this.confirmed()));
      this.last.set(m);
      this.text.set('');
      this.confirmed.set(false);
      this.sent.emit(m);
    } catch (error) {
      this.problem.set(toApiProblem(error));
    } finally {
      this.busy.set(false);
    }
  }
}

/**
 * Messages of the home (M25 part 1): alert to all the compatible devices with preview and
 * explicit confirmation, and the history with the outcome of each delivery.
 */
@Component({
  selector: 'app-home-messages',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoPipe, LocalizedDatePipe],
  template: `
    <h2>{{ 'control.homeTitle' | transloco }}</h2>
    <p class="muted">{{ 'control.homeDescription' | transloco }}</p>
    @if (canSend()) {
      <form class="stack" data-testid="broadcast-form" (submit)="$event.preventDefault(); showPreview()">
        <label>{{ 'control.messageTitle' | transloco }}
          <input #t [maxLength]="maxTitle" [value]="title()" (input)="title.set(t.value); preview.set(null)" />
        </label>
        <label>{{ 'control.messageText' | transloco }}
          <textarea #m rows="3" [maxLength]="maxMessage" [value]="text()" (input)="text.set(m.value); preview.set(null)"
            data-testid="broadcast-text"></textarea>
        </label>
        <button type="submit" [disabled]="busy() || text().trim().length === 0" data-testid="broadcast-preview">
          {{ 'control.preview' | transloco }}</button>
      </form>
      @if (preview(); as p) {
        <div class="card inner" data-testid="broadcast-preview-box">
          <h3>{{ 'control.previewTitle' | transloco }}</h3>
          <blockquote>@if (p.title) { <strong>{{ p.title }}</strong><br /> }{{ p.message }}</blockquote>
          <p><strong>{{ 'control.recipients' | transloco: { count: p.recipients.length } }}</strong></p>
          <ul data-testid="broadcast-recipients">
            @for (r of p.recipients; track r.deviceId) {
              <li>{{ r.deviceName }} <span class="small muted">· notify.{{ r.message.target }}</span></li>
            }
          </ul>
          <details>
            <summary>{{ 'control.excluded' | transloco: { count: p.excluded.length } }}</summary>
            <ul data-testid="broadcast-excluded">
              @for (r of p.excluded; track r.deviceId) {
                <li>{{ r.deviceName }} <span class="small muted">· {{ 'control.reason.' + r.message.reason | transloco }}</span></li>
              }
            </ul>
          </details>
          @if (p.recipients.length > 0) {
            <label class="inline">
              <input type="checkbox" [checked]="confirmed()" (change)="confirmed.set(!confirmed())" data-testid="broadcast-confirm" />
              {{ 'control.confirmAll' | transloco: { count: p.recipients.length } }}
            </label>
            <button type="button" (click)="sendAll(p)" [disabled]="busy() || !confirmed()" data-testid="broadcast-send">
              {{ 'control.sendAll' | transloco: { count: p.recipients.length } }}</button>
          } @else {
            <p class="alert">{{ 'control.noRecipients' | transloco }}</p>
          }
        </div>
      }
    }
    @if (problem(); as p) { <div class="alert error" role="alert">{{ p.messageKey | transloco }}</div> }

    <h3>{{ 'control.history' | transloco }} <button type="button" class="link" (click)="loadHistory()">{{ 'control.refresh' | transloco }}</button></h3>
    <table class="list" data-testid="message-history">
      <thead>
        <tr>
          <th>{{ 'control.when' | transloco }}</th>
          <th>{{ 'control.device' | transloco }}</th>
          <th>{{ 'control.messageText' | transloco }}</th>
          <th>{{ 'control.outcome' | transloco }}</th>
        </tr>
      </thead>
      <tbody>
        @for (m of history(); track m.id) {
          <tr>
            <td class="small">{{ m.createdAt | appDate: 'short' }}</td>
            <td>{{ m.deviceName }}@if (m.broadcastId) { <span class="badge">{{ 'control.broadcast' | transloco }}</span> }</td>
            <td class="small">@if (m.title) { <strong>{{ m.title }}</strong> · }{{ m.message }}</td>
            <td><span class="badge" [class.ok]="m.status === 'SENT'" [class.warn]="m.status === 'FAILED' || m.status === 'EXPIRED'">
              {{ 'control.messageStatus.' + m.status | transloco }}</span>
              @if (m.errorCode) { <span class="small muted">{{ 'control.error.' + m.errorCode | transloco }}</span> }</td>
          </tr>
        } @empty {
          <tr><td colspan="4" class="muted">{{ 'control.noHistory' | transloco }}</td></tr>
        }
      </tbody>
    </table>
  `,
})
export class HomeMessagesComponent implements OnInit {
  private readonly api = inject(ControlApi);

  readonly homeId = input.required<string>();
  readonly canSend = input(false);

  readonly maxTitle = MAX_TITLE;
  readonly maxMessage = MAX_MESSAGE;
  readonly title = signal('');
  readonly text = signal('');
  readonly preview = signal<BroadcastPreview | null>(null);
  readonly confirmed = signal(false);
  readonly busy = signal(false);
  readonly problem = signal<ApiProblem | null>(null);
  readonly history = signal<DeviceMessage[]>([]);

  ngOnInit(): void {
    void this.loadHistory();
  }

  async loadHistory(): Promise<void> {
    try {
      this.history.set(await firstValueFrom(this.api.history(this.homeId())));
    } catch (error) {
      this.problem.set(toApiProblem(error));
    }
  }

  async showPreview(): Promise<void> {
    await this.run(async () => {
      this.confirmed.set(false);
      this.preview.set(await firstValueFrom(this.api.preview(this.homeId(), this.title().trim(), this.text().trim())));
    });
  }

  async sendAll(p: BroadcastPreview): Promise<void> {
    await this.run(async () => {
      await firstValueFrom(this.api.broadcast(this.homeId(), p.title ?? '', p.message, p.previewToken, this.confirmed()));
      this.preview.set(null);
      this.confirmed.set(false);
      this.text.set('');
      this.title.set('');
      await this.loadHistory();
    });
  }

  private async run(action: () => Promise<void>): Promise<void> {
    this.busy.set(true);
    this.problem.set(null);
    try {
      await action();
    } catch (error) {
      this.problem.set(toApiProblem(error));
    } finally {
      this.busy.set(false);
    }
  }
}
