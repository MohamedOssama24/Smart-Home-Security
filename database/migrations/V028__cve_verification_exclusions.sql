-- M21 (ADR-089, docs/32-CVE.md): CVE of the device hardware/firmware, confirmed vs to-verify,
-- exclusions of one CVE on one device with their history.
--
-- * findings.finding_type: new VULNERABILITY_TO_VERIFY (CVE that cannot be confirmed: shown apart,
--   weight 0 in the risk score). The CVE findings of M10 that were not confirmed are converted below.
-- * findings.exclusion_id: the CVE exclusion that set the finding's status (FALSE_POSITIVE or
--   ACCEPTED_RISK); its revocation reopens the finding.
-- * vulnerability_cpe_matches.platform_cpes: for a criterion of an NVD "AND" configuration, the
--   vendor:product of the other (non vulnerable) components, e.g. the hardware a firmware must run
--   on. "*" = a component could not be stored: the platform is unknown. Filled by the next NVD sync.
-- * device_vulnerabilities: source (SERVICE banner or DEVICE firmware/CPE), verification and its
--   reason. NULL verification = row written before M21: derived from the finding type when read.
-- * vulnerability_exclusions: one row per exclusion period of (device, CVE). Rows are never deleted
--   (except with their device) and only the revocation fields can be set, once: the rows of a
--   (device, CVE) are its history. At most one active exclusion per (device, CVE).

ALTER TABLE findings
    DROP CONSTRAINT findings_finding_type_check,
    ADD CONSTRAINT findings_finding_type_check CHECK (finding_type IN ('CONFIRMED_VULNERABILITY', 'POTENTIAL_RISK',
        'SUSPICIOUS_CONFIGURATION', 'UNVERIFIED_INFORMATION', 'VULNERABILITY_TO_VERIFY'));

-- Same classification for the data already stored (ADR-089): a CVE finding of M10 that was not
-- confirmed (POTENTIAL_RISK: version not reliable, service not confirmed or product only) is a CVE to
-- verify, weight 0, as the next analysis would classify it. The risk snapshots already computed stay
-- as they are (history, engine 2026.11-1): the next scan computes the score with the new model.
UPDATE findings SET finding_type = 'VULNERABILITY_TO_VERIFY'
WHERE finding_type = 'POTENTIAL_RISK' AND rule_id IN ('cve.version-match', 'cve.product-only');

ALTER TABLE vulnerability_cpe_matches
    ADD COLUMN platform_cpes text[] NOT NULL DEFAULT '{}' CHECK (cardinality(platform_cpes) <= 32);

ALTER TABLE device_vulnerabilities
    ADD COLUMN source text NOT NULL DEFAULT 'SERVICE' CHECK (source IN ('SERVICE', 'DEVICE')),
    ADD COLUMN verification text CHECK (verification IN ('CONFIRMED', 'TO_VERIFY')),
    ADD COLUMN verification_reason text CHECK (verification_reason ~ '^[A-Z_]{1,40}$');
CREATE INDEX device_vulnerabilities_device_cve_idx ON device_vulnerabilities (device_id, cve_id);

CREATE TABLE vulnerability_exclusions (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    tenant_id        uuid NOT NULL REFERENCES tenants (id),
    home_id          uuid NOT NULL,
    device_id        uuid NOT NULL,
    cve_id           text NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    reason           text NOT NULL CHECK (reason IN ('FALSE_POSITIVE', 'VENDOR_PATCHED', 'NOT_APPLICABLE',
                                                     'MITIGATED', 'ACCEPTED_RISK')),
    note             text NOT NULL CHECK (length(note) BETWEEN 1 AND 1000),
    matched_source   text NOT NULL CHECK (matched_source IN ('SERVICE', 'DEVICE')),
    matched_product  text CHECK (length(matched_product) <= 128),
    matched_version  text CHECK (length(matched_version) <= 64),
    created_by       uuid NOT NULL REFERENCES users (id),
    created_at       timestamptz NOT NULL,
    revoked_at       timestamptz,
    revoked_by       uuid REFERENCES users (id),
    revoke_reason    text CHECK (revoke_reason IN ('USER', 'VERSION_CHANGED')),
    revoke_note      text CHECK (length(revoke_note) BETWEEN 1 AND 1000),
    new_version      text CHECK (length(new_version) <= 64),
    FOREIGN KEY (tenant_id, home_id) REFERENCES homes (tenant_id, id),
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id),
    CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL)),
    CHECK (revoke_reason IS DISTINCT FROM 'USER' OR (revoked_by IS NOT NULL AND revoke_note IS NOT NULL))
);
CREATE UNIQUE INDEX vulnerability_exclusions_active_idx ON vulnerability_exclusions (device_id, cve_id)
    WHERE revoked_at IS NULL;
CREATE INDEX vulnerability_exclusions_home_idx ON vulnerability_exclusions (tenant_id, home_id, created_at DESC);
CREATE INDEX vulnerability_exclusions_history_idx ON vulnerability_exclusions (device_id, cve_id, created_at DESC);

-- history: an exclusion is never edited, it can only be revoked once. The only other change is
-- device_id, when two device records of the same home are merged (the history follows the device).
CREATE FUNCTION vulnerability_exclusions_revoke_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.tenant_id, NEW.home_id, NEW.cve_id, NEW.reason, NEW.note, NEW.matched_source,
            NEW.matched_product, NEW.matched_version, NEW.created_by, NEW.created_at)
        IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.home_id, OLD.cve_id, OLD.reason, OLD.note,
            OLD.matched_source, OLD.matched_product, OLD.matched_version, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'only the revocation of a vulnerability exclusion can be recorded';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND (NEW.revoked_at, NEW.revoked_by, NEW.revoke_reason, NEW.revoke_note,
            NEW.new_version) IS DISTINCT FROM (OLD.revoked_at, OLD.revoked_by, OLD.revoke_reason, OLD.revoke_note,
            OLD.new_version) THEN
        RAISE EXCEPTION 'vulnerability exclusion % is already revoked', OLD.id;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER vulnerability_exclusions_history BEFORE UPDATE ON vulnerability_exclusions
    FOR EACH ROW EXECUTE FUNCTION vulnerability_exclusions_revoke_only();

ALTER TABLE findings
    ADD COLUMN exclusion_id uuid,
    ADD FOREIGN KEY (tenant_id, exclusion_id) REFERENCES vulnerability_exclusions (tenant_id, id);
CREATE INDEX findings_exclusion_idx ON findings (exclusion_id) WHERE exclusion_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- RBAC: same roles that triage findings
-- ---------------------------------------------------------------------------
INSERT INTO permissions (code, description) VALUES
    ('vulnerability:exclude', 'Exclude one CVE of one device (reason and note mandatory) or reinstate it');

INSERT INTO role_permissions (role_code, permission_code) VALUES
    ('SUPER_ADMIN', 'vulnerability:exclude'),
    ('ORGANIZATION_ADMIN', 'vulnerability:exclude'),
    ('TECHNICIAN', 'vulnerability:exclude'),
    ('CUSTOMER', 'vulnerability:exclude');

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------
ALTER TABLE vulnerability_exclusions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vulnerability_exclusions
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
