BEGIN;

DROP FUNCTION IF EXISTS public.spiffebroker_purge(interval, interval, integer);
DROP FUNCTION IF EXISTS public.spiffebroker_revocations_since(bigint, bigint, integer);
DROP TABLE IF EXISTS audit_events, revocations, revocation_feed, signing_keys, svids, sessions,
    attestation_replays, join_tokens, entries, trust_sources, tenants;
DROP FUNCTION IF EXISTS spiffebroker_append_only();

COMMIT;
