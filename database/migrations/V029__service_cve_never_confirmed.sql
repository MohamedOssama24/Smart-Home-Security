-- V029 (M21 revision, ADR-090): a CVE read from a service banner is never confirmed.
-- A banner declares the upstream version, not the patch level: distributions and vendors backport
-- fixes without changing it (e.g. "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" is patched for CVE-2024-6387).
-- The service CVEs stored before this revision get the classification a new analysis gives them:
-- to verify (weight 0 in the risk score, no alert). Only the service CVEs that were CONFIRMED are
-- touched: rows already to verify keep their reason (PRODUCT_ONLY, VERSION_NOT_RELIABLE...), the
-- device firmware CVEs (cve.device-*) and every other rule are unchanged.

-- stored CONFIRMED, or stored before V028 without a verification (derived from the confirmed finding)
UPDATE device_vulnerabilities dv
SET verification = 'TO_VERIFY', verification_reason = 'SERVICE_BANNER_ONLY'
FROM findings f
WHERE dv.finding_id = f.id AND dv.source = 'SERVICE'
  AND (dv.verification = 'CONFIRMED'
       OR (dv.verification IS NULL AND f.finding_type = 'CONFIRMED_VULNERABILITY'));

-- open alerts of those findings: resolved, as the next scan would do (AlertService)
UPDATE alerts a SET resolved_at = now()
FROM findings f
WHERE a.dedup_key = 'finding:' || f.id AND a.resolved_at IS NULL
  AND f.rule_id = 'cve.version-match' AND f.finding_type = 'CONFIRMED_VULNERABILITY';

-- same type, confidence and reason (params: dashboard and PDF) as a new analysis
UPDATE findings
SET finding_type = 'VULNERABILITY_TO_VERIFY', confidence = 'MEDIUM',
    params = params || '{"verificationReason": "SERVICE_BANNER_ONLY"}'::jsonb
WHERE rule_id = 'cve.version-match' AND finding_type = 'CONFIRMED_VULNERABILITY';
