-- V030 (M21, ADR-091): alert type KEV_TO_VERIFY. A service CVE to verify (ADR-090) that is in the
-- CISA KEV catalog raises a priority alert of its own type: never presented as confirmed, no
-- effect on the risk score. Only the allowed values of the two type columns change; no data.

ALTER TABLE alerts DROP CONSTRAINT alerts_type_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_type_check
    CHECK (type IN ('NEW_FINDING', 'FINDING_RESOLVED', 'SCORE_DROPPED', 'NEW_DEVICE', 'SCAN_FAILED',
                    'AGENT_OFFLINE', 'KEV_TO_VERIFY'));

ALTER TABLE notification_preferences DROP CONSTRAINT notification_preferences_alert_type_check;
ALTER TABLE notification_preferences ADD CONSTRAINT notification_preferences_alert_type_check
    CHECK (alert_type IN ('NEW_FINDING', 'FINDING_RESOLVED', 'SCORE_DROPPED', 'NEW_DEVICE', 'SCAN_FAILED',
                          'AGENT_OFFLINE', 'KEV_TO_VERIFY'));
