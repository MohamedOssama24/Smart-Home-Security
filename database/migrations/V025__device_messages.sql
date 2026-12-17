-- Milestone 25, part 1 (docs/31-DEVICE-CONTROL.md, ADR-084): capabilities of the devices and
-- messages shown on the devices that support them.
-- * scan_gateway_devices: entity domains of each Home Assistant device (to detect the commands
--   it accepts) and its notify service (to show a message on it), as read by the agent.
-- * device_messages: every message the user sent to a device, also one by one for a broadcast
--   (same broadcast_id). Delivered only by the agent of the home, through a signed job; the
--   backend never contacts the devices. Kept when the device is deleted (device_id NULL).
-- Notifications to the owner (alerts, e-mail, push) stay in alerts/alert_deliveries: separate.

ALTER TABLE scan_gateway_devices
    ADD COLUMN domains        text[] NOT NULL DEFAULT '{}' CHECK (cardinality(domains) <= 32),
    ADD COLUMN notify_service text CHECK (notify_service ~ '^[a-z0-9_]{1,100}$');

CREATE TABLE device_messages (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    home_id        uuid NOT NULL,
    device_id      uuid,
    device_name    text NOT NULL CHECK (length(device_name) BETWEEN 1 AND 255),
    broadcast_id   uuid,
    agent_id       uuid NOT NULL,
    channel        text NOT NULL CHECK (channel IN ('HOME_ASSISTANT_NOTIFY')),
    target         text NOT NULL CHECK (target ~ '^[a-z0-9_]{1,100}$'),
    title          text CHECK (length(title) BETWEEN 1 AND 60),
    body           text NOT NULL CHECK (length(body) BETWEEN 1 AND 500),
    status         text NOT NULL CHECK (status IN ('QUEUED', 'DISPATCHED', 'SENT', 'FAILED', 'EXPIRED')),
    error_code     text CHECK (error_code ~ '^[A-Z_]{1,40}$'),
    requested_by   uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at     timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    dispatched_at  timestamptz,
    completed_at   timestamptz,
    FOREIGN KEY (tenant_id, home_id) REFERENCES homes (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, agent_id) REFERENCES agents (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE SET NULL (device_id)
);
CREATE INDEX device_messages_home_idx ON device_messages (home_id, created_at DESC);
CREATE INDEX device_messages_queue_idx ON device_messages (agent_id, created_at) WHERE status = 'QUEUED';

ALTER TABLE device_messages ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_messages
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

INSERT INTO permissions (code, description) VALUES
    ('device:message', 'Send messages shown on the devices that support them');

INSERT INTO role_permissions (role_code, permission_code) VALUES
    ('SUPER_ADMIN', 'device:message'), ('ORGANIZATION_ADMIN', 'device:message'),
    ('TECHNICIAN', 'device:message'), ('CUSTOMER', 'device:message');
