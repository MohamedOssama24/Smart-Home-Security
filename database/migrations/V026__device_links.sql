-- M25 (ADR-085): automatic, verifiable link between a device of the network and a device of
-- Home Assistant, and notify entities as message targets.
-- * scan_gateway_devices.ips: private IPv4 addresses that the entities of the Home Assistant device
--   report; the device seen at that address in the same scan is linked to it;
-- * notify targets: a legacy service ("mobile_app_pixel_7") or a notify entity
--   ("notify.living_room_tv", called through notify.send_message).

ALTER TABLE scan_gateway_devices
    ADD COLUMN ips text[] NOT NULL DEFAULT '{}' CHECK (cardinality(ips) <= 8);

ALTER TABLE scan_gateway_devices
    DROP CONSTRAINT scan_gateway_devices_notify_service_check,
    ADD CONSTRAINT scan_gateway_devices_notify_service_check
        CHECK (notify_service ~ '^(notify[.])?[a-z0-9_]{1,100}$');

ALTER TABLE device_messages
    DROP CONSTRAINT device_messages_target_check,
    ADD CONSTRAINT device_messages_target_check CHECK (target ~ '^(notify[.])?[a-z0-9_]{1,100}$');
