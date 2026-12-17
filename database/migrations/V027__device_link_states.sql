-- Milestone 25, verification of the links (docs/31-DEVICE-CONTROL.md §3, ADR-086).
-- * scan_gateway_devices: id of the device in Home Assistant (to follow it across scans) and the
--   evidence that ties its notify target to it (entity registry or configuration entry).
-- * device_links: the link between a device of the home and a device of Home Assistant, kept
--   across scans with its source, origin scan, dates and state. VERIFIED (MAC, IP confirmed by a
--   later scan, or the user), PROBABLE (IP seen in one scan), UNVERIFIED (name only), SUSPENDED
--   (the IP changed, the link became ambiguous or was contradicted), REVOKED (by the user: never
--   restored automatically). Only VERIFIED links enable commands and messages.
-- * device_link_events: every change of state, automatic or by the user (audit of the links).
-- * device_messages.ha_device_id: device of Home Assistant of the link when the message was
--   queued: the backend and the agent check it again just before sending.

ALTER TABLE scan_gateway_devices
    ADD COLUMN ha_device_id    text CHECK (ha_device_id ~ '^[0-9a-zA-Z_-]{1,64}$'),
    ADD COLUMN notify_evidence text CHECK (notify_evidence IN ('ENTITY_DEVICE', 'CONFIG_ENTRY'));

ALTER TABLE device_messages
    ADD COLUMN ha_device_id text CHECK (ha_device_id ~ '^[0-9a-zA-Z_-]{1,64}$');

CREATE TABLE device_links (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    home_id        uuid NOT NULL,
    device_id      uuid NOT NULL,
    ha_device_id   text NOT NULL CHECK (ha_device_id ~ '^[0-9a-zA-Z_-]{1,64}$'),
    ha_name        text CHECK (length(ha_name) BETWEEN 1 AND 255),
    kind           text NOT NULL CHECK (kind IN ('MAC', 'IP', 'NAME', 'USER')),
    source         text NOT NULL CHECK (source IN ('AUTOMATIC', 'USER')),
    status         text NOT NULL CHECK (status IN ('VERIFIED', 'PROBABLE', 'UNVERIFIED', 'SUSPENDED', 'REVOKED')),
    reason         text CHECK (reason ~ '^[A-Z_]{1,40}$'),
    evidence       text CHECK (length(evidence) BETWEEN 1 AND 64),
    origin_scan_id uuid REFERENCES scans (id) ON DELETE SET NULL,
    last_scan_id   uuid REFERENCES scans (id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    verified_at    timestamptz,
    UNIQUE (device_id, ha_device_id),
    FOREIGN KEY (tenant_id, home_id) REFERENCES homes (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX device_links_home_idx ON device_links (home_id);
CREATE UNIQUE INDEX device_links_tenant_idx ON device_links (tenant_id, id);

ALTER TABLE device_links ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_links
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

CREATE TABLE device_link_events (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    home_id       uuid NOT NULL,
    link_id       uuid NOT NULL,
    action        text NOT NULL CHECK (action IN ('CREATED', 'VERIFIED', 'SUSPENDED', 'RESTORED', 'CONFIRMED',
                                                   'REVOKED', 'CORRECTED', 'UPDATED')),
    old_status    text,
    new_status    text NOT NULL,
    reason        text CHECK (reason ~ '^[A-Z_]{1,40}$'),
    evidence      text CHECK (length(evidence) BETWEEN 1 AND 64),
    scan_id       uuid REFERENCES scans (id) ON DELETE SET NULL,
    actor_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, home_id) REFERENCES homes (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, link_id) REFERENCES device_links (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX device_link_events_link_idx ON device_link_events (link_id, created_at);

ALTER TABLE device_link_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_link_events
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
