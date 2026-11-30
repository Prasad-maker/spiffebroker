-- SpiffeBroker schema.
--
-- Tenant isolation is enforced twice: every query filters by tenant_id, and
-- row-level security (RLS) confines the application role to the rows of the
-- tenant bound to the current transaction with
--   SELECT set_config('spiffebroker.tenant_id', '<uuid>', true);
-- An unset tenant matches no rows (fail closed). RLS is enabled but not
-- forced, so the owner role (migrations and the SECURITY DEFINER functions
-- below) is not subject to it.
--
-- The application role may only make the mutations the broker needs, down
-- to the column: it can mark a join token used, an SVID renewed or a session
-- revoked, but never rewrite who an SVID was issued to. Audit events and
-- revocations are append-only; only the owner's purge function deletes
-- them, once expired.

BEGIN;

CREATE TABLE tenants (
    id           uuid        PRIMARY KEY,
    name         text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    trust_domain text        NOT NULL CHECK (char_length(trust_domain) BETWEEN 1 AND 255),
    -- Increases with every change to the tenant's trust bundle.
    bundle_seq   bigint      NOT NULL DEFAULT 1 CHECK (bundle_seq >= 1),
    created_at   timestamptz NOT NULL,
    created_by   text        NOT NULL,
    CONSTRAINT tenants_trust_domain_key UNIQUE (trust_domain)
);

CREATE TABLE trust_sources (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL,
    name            text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    kind            text        NOT NULL CHECK (kind IN ('kubernetes', 'oidc')),
    issuer          text        NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
    audience        text        NOT NULL,
    jwks_url        text        NOT NULL DEFAULT '',
    jwks            jsonb,
    selector_claims text[]      NOT NULL DEFAULT '{}',
    single_use      boolean     NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL,
    created_by      text        NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT trust_sources_name_key UNIQUE (tenant_id, name),
    CONSTRAINT trust_sources_issuer_key UNIQUE (tenant_id, issuer),
    CONSTRAINT trust_sources_one_key_set CHECK ((jwks_url <> '') <> (jwks IS NOT NULL))
);

CREATE TABLE entries (
    tenant_id       uuid        NOT NULL REFERENCES tenants (id),
    id              uuid        NOT NULL,
    spiffe_id       text        NOT NULL CHECK (spiffe_id LIKE 'spiffe://%'),
    -- NULL for entries that only accept join tokens.
    trust_source_id uuid,
    selectors       text[]      NOT NULL,
    grants          jsonb       NOT NULL CHECK (jsonb_typeof(grants) = 'array'),
    jwt_ttl_ms      bigint      NOT NULL CHECK (jwt_ttl_ms > 0),
    x509_ttl_ms     bigint      NOT NULL CHECK (x509_ttl_ms > 0),
    session_ttl_ms  bigint      NOT NULL CHECK (session_ttl_ms > 0),
    created_at      timestamptz NOT NULL,
    created_by      text        NOT NULL,
    PRIMARY KEY (tenant_id, id),
    -- A trust source cannot be deleted while entries use it.
    CONSTRAINT entries_trust_source_fkey FOREIGN KEY (tenant_id, trust_source_id) REFERENCES trust_sources (tenant_id, id),
    CONSTRAINT entries_identity_key UNIQUE NULLS NOT DISTINCT (tenant_id, trust_source_id, spiffe_id, selectors)
);
CREATE INDEX entries_source_idx ON entries (tenant_id, trust_source_id);

-- Single-use bootstrap credentials; only the SHA-256 digest is stored.
CREATE TABLE join_tokens (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    id         uuid        NOT NULL,
    token_hash bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
    entry_id   uuid        NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL,
    created_by text        NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT join_tokens_hash_key UNIQUE (tenant_id, token_hash),
    CONSTRAINT join_tokens_entry_fkey FOREIGN KEY (tenant_id, entry_id) REFERENCES entries (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX join_tokens_expires_idx ON join_tokens (expires_at);

-- Single-use attestation tokens seen; the primary key rejects replays
-- across replicas.
CREATE TABLE attestation_replays (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    source_id  uuid        NOT NULL,
    token_id   text        NOT NULL CHECK (char_length(token_id) BETWEEN 1 AND 256),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, source_id, token_id)
);
CREATE INDEX attestation_replays_expires_idx ON attestation_replays (expires_at);

-- A session links the SVIDs issued since one attestation.
CREATE TABLE sessions (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    id          uuid        NOT NULL,
    entry_id    uuid        NOT NULL,
    spiffe_id   text        NOT NULL,
    attestation text        NOT NULL,
    created_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- Issued SVIDs (never the credentials themselves). renewed_at is the only
-- column that changes and is not indexed, so that update stays a heap-only
-- tuple update in the free space fillfactor leaves.
CREATE TABLE svids (
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    id         text        NOT NULL CHECK (char_length(id) BETWEEN 1 AND 64),
    kind       text        NOT NULL CHECK (kind IN ('jwt', 'x509')),
    session_id uuid        NOT NULL,
    entry_id   uuid        NOT NULL,
    spiffe_id  text        NOT NULL,
    audience   text[]      NOT NULL DEFAULT '{}',
    scopes     text[]      NOT NULL DEFAULT '{}',
    key_id     text        NOT NULL,
    parent_id  text,
    issued_at  timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    renewed_at timestamptz,
    PRIMARY KEY (tenant_id, id)
) WITH (fillfactor = 90);
CREATE INDEX svids_expires_idx ON svids (expires_at);

-- JWT signing keys and X.509 CAs. Private keys are sealed with AES-256-GCM
-- under the key encryption key, which never reaches the database, and are
-- destroyed when a key expires.
CREATE TABLE signing_keys (
    tenant_id          uuid        NOT NULL REFERENCES tenants (id),
    id                 text        NOT NULL,
    kind               text        NOT NULL CHECK (kind IN ('jwt', 'x509')),
    algorithm          text        NOT NULL,
    status             text        NOT NULL CHECK (status IN ('staged', 'active', 'retired', 'expired')),
    public_key         bytea       NOT NULL,
    sealed_private_key bytea,
    certificate        bytea,
    not_after          timestamptz,
    created_at         timestamptz NOT NULL,
    activated_at       timestamptz,
    retired_at         timestamptz,
    publish_until      timestamptz,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT signing_keys_private_key_destroyed CHECK ((status IN ('retired', 'expired')) = (sealed_private_key IS NULL)),
    CONSTRAINT signing_keys_x509_certificate CHECK ((kind = 'x509') = (certificate IS NOT NULL))
);
-- At most one signing and one waiting key per kind, ever.
CREATE UNIQUE INDEX signing_keys_one_active_idx ON signing_keys (tenant_id, kind) WHERE status = 'active';
CREATE UNIQUE INDEX signing_keys_one_staged_idx ON signing_keys (tenant_id, kind) WHERE status = 'staged';

-- The head of the revocation feed. Every revoking transaction locks this row
-- until it commits, so sequence numbers are assigned in commit order and a
-- reader resuming after sequence n can never miss a revocation that commits
-- later with a lower number.
CREATE TABLE revocation_feed (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    head      bigint  NOT NULL CHECK (head >= 0)
);
INSERT INTO revocation_feed (singleton, head) VALUES (true, 0);

CREATE TABLE revocations (
    tenant_id    uuid        NOT NULL REFERENCES tenants (id),
    id           uuid        NOT NULL,
    seq          bigint      NOT NULL CHECK (seq >= 1),
    trust_domain text        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('svid', 'session', 'spiffe_id', 'key')),
    value        text        NOT NULL CHECK (char_length(value) BETWEEN 1 AND 2048),
    reason       text        NOT NULL DEFAULT '',
    revoked_at   timestamptz NOT NULL,
    -- When every credential the revocation can match has expired.
    expires_at   timestamptz NOT NULL,
    revoked_by   text        NOT NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT revocations_seq_key UNIQUE (seq)
);
CREATE INDEX revocations_lookup_idx ON revocations (tenant_id, kind, value);
CREATE INDEX revocations_expires_idx ON revocations (expires_at);

-- Written in the same transaction as the change each event records.
CREATE TABLE audit_events (
    tenant_id   uuid        NOT NULL REFERENCES tenants (id),
    id          uuid        NOT NULL,
    occurred_at timestamptz NOT NULL,
    actor       text        NOT NULL,
    action      text        NOT NULL,
    subject     text        NOT NULL,
    details     jsonb       NOT NULL DEFAULT '{}',
    request_id  text        NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX audit_events_action_idx ON audit_events (tenant_id, action, id);
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at);

-- Append-only tables: no role may update or truncate them, even one granted
-- those privileges by mistake; only the table owner (the purge function)
-- may delete.
CREATE FUNCTION spiffebroker_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
         WHERE c.oid = TG_RELID AND c.relowner = (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user)
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'spiffebroker: % on % is not allowed; the table is append-only', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['audit_events', 'revocations'] LOOP
        EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION spiffebroker_append_only()', t || '_append_only', t);
        EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION spiffebroker_append_only()', t || '_no_truncate', t);
    END LOOP;
END;
$$;

-- Row-level security. Tenants are public routing data (trust domain names
-- are published in bundles), but a tenant row can only be created or
-- updated by a transaction bound to it.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenants_read ON tenants FOR SELECT USING (true);
CREATE POLICY tenants_insert ON tenants FOR INSERT
    WITH CHECK (id = NULLIF(current_setting('spiffebroker.tenant_id', true), '')::uuid);
CREATE POLICY tenants_update ON tenants FOR UPDATE
    USING (id = NULLIF(current_setting('spiffebroker.tenant_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('spiffebroker.tenant_id', true), '')::uuid);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'trust_sources', 'entries', 'join_tokens', 'attestation_replays', 'sessions',
        'svids', 'signing_keys', 'revocations', 'audit_events'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I '
            'USING (tenant_id = NULLIF(current_setting(''spiffebroker.tenant_id'', true), '''')::uuid) '
            'WITH CHECK (tenant_id = NULLIF(current_setting(''spiffebroker.tenant_id'', true), '''')::uuid)', t);
    END LOOP;
END;
$$;

-- Cross-tenant operations. SECURITY DEFINER functions run as the owner and
-- bypass RLS, so they are narrowly scoped, pin search_path and qualify
-- every reference.

-- The revocation feed every replica follows. Revocations are public: they
-- are served to relying parties.
CREATE FUNCTION public.spiffebroker_revocations_since(p_since bigint, p_head bigint, p_limit integer)
    RETURNS TABLE (seq bigint, trust_domain text, kind text, value text, reason text, revoked_at timestamptz, expires_at timestamptz)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT r.seq, r.trust_domain, r.kind, r.value, r.reason, r.revoked_at, r.expires_at
      FROM public.revocations r
     WHERE r.seq > p_since AND r.seq <= p_head AND r.expires_at > now()
     ORDER BY r.seq
     LIMIT LEAST(GREATEST(p_limit, 1), 10000);
$$;

-- Deletes expired records in bounded batches. Ages are measured on the
-- database clock and floors apply, so even a compromised broker cannot
-- purge live replay records, active revocations or recent audit events.
CREATE FUNCTION public.spiffebroker_purge(p_margin interval, p_audit_retention interval, p_limit integer)
    RETURNS TABLE (target text, deleted bigint)
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    cutoff timestamptz := now() - GREATEST(p_margin, interval '1 minute');
    lim integer := LEAST(GREATEST(p_limit, 1), 50000);
BEGIN
    target := 'attestation_replays';
    WITH d AS (DELETE FROM public.attestation_replays x USING (
        SELECT tenant_id, source_id, token_id FROM public.attestation_replays
         WHERE expires_at < cutoff LIMIT lim FOR UPDATE SKIP LOCKED) v
        WHERE x.tenant_id = v.tenant_id AND x.source_id = v.source_id AND x.token_id = v.token_id RETURNING 1)
    SELECT count(*) INTO deleted FROM d;
    RETURN NEXT;

    target := 'join_tokens';
    WITH d AS (DELETE FROM public.join_tokens x USING (
        SELECT tenant_id, id FROM public.join_tokens WHERE expires_at < cutoff LIMIT lim FOR UPDATE SKIP LOCKED) v
        WHERE x.tenant_id = v.tenant_id AND x.id = v.id RETURNING 1)
    SELECT count(*) INTO deleted FROM d;
    RETURN NEXT;

    target := 'svids';
    WITH d AS (DELETE FROM public.svids x USING (
        SELECT tenant_id, id FROM public.svids WHERE expires_at < cutoff LIMIT lim FOR UPDATE SKIP LOCKED) v
        WHERE x.tenant_id = v.tenant_id AND x.id = v.id RETURNING 1)
    SELECT count(*) INTO deleted FROM d;
    RETURN NEXT;

    target := 'sessions';
    WITH d AS (DELETE FROM public.sessions x USING (
        SELECT tenant_id, id FROM public.sessions WHERE expires_at < cutoff LIMIT lim FOR UPDATE SKIP LOCKED) v
        WHERE x.tenant_id = v.tenant_id AND x.id = v.id RETURNING 1)
    SELECT count(*) INTO deleted FROM d;
    RETURN NEXT;

    target := 'revocations';
    WITH d AS (DELETE FROM public.revocations x USING (
        SELECT tenant_id, id FROM public.revocations WHERE expires_at < cutoff LIMIT lim FOR UPDATE SKIP LOCKED) v
        WHERE x.tenant_id = v.tenant_id AND x.id = v.id RETURNING 1)
    SELECT count(*) INTO deleted FROM d;
    RETURN NEXT;

    IF p_audit_retention IS NOT NULL THEN
        target := 'audit_events';
        WITH d AS (DELETE FROM public.audit_events x USING (
            SELECT tenant_id, id FROM public.audit_events
             WHERE occurred_at < now() - GREATEST(p_audit_retention, interval '1 day')
             LIMIT lim FOR UPDATE SKIP LOCKED) v
            WHERE x.tenant_id = v.tenant_id AND x.id = v.id RETURNING 1)
        SELECT count(*) INTO deleted FROM d;
        RETURN NEXT;
    END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.spiffebroker_revocations_since(bigint, bigint, integer) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.spiffebroker_purge(interval, interval, integer) FROM PUBLIC;

-- Least-privilege grants. Roles are created out of band (see
-- deploy/sql/bootstrap-roles.sql); grants are skipped with a notice when a
-- role does not exist, so the schema can be migrated in isolation.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'spiffebroker_app') THEN
        GRANT SELECT, INSERT ON tenants, attestation_replays, revocations, audit_events TO spiffebroker_app;
        GRANT UPDATE (bundle_seq) ON tenants TO spiffebroker_app;
        GRANT SELECT, INSERT, DELETE ON trust_sources, entries TO spiffebroker_app;
        GRANT SELECT, INSERT ON join_tokens, sessions, svids, signing_keys TO spiffebroker_app;
        GRANT UPDATE (used_at) ON join_tokens TO spiffebroker_app;
        GRANT UPDATE (revoked_at) ON sessions TO spiffebroker_app;
        GRANT UPDATE (renewed_at) ON svids TO spiffebroker_app;
        GRANT UPDATE (status, sealed_private_key, activated_at, retired_at, publish_until) ON signing_keys TO spiffebroker_app;
        GRANT SELECT, UPDATE (head) ON revocation_feed TO spiffebroker_app;
        GRANT EXECUTE ON FUNCTION public.spiffebroker_revocations_since(bigint, bigint, integer) TO spiffebroker_app;
        GRANT EXECUTE ON FUNCTION public.spiffebroker_purge(interval, interval, integer) TO spiffebroker_app;
    ELSE
        RAISE NOTICE 'role spiffebroker_app does not exist; skipping grants';
    END IF;
END;
$$;

COMMIT;
