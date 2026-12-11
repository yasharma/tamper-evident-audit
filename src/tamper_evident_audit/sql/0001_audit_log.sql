-- 0001: the append-only, hash-chained audit log.
--
-- A writer inserts only the canonical JSON of a validated event:
--
--     INSERT INTO audit_events (canonical_event) VALUES ($1)
--     RETURNING sequence, prev_hash, event_digest, entry_hash;
--
-- A BEFORE INSERT trigger assigns the next sequence number, computes the event digest
-- and entry hash exactly as tamper_evident_audit.chain does, and fills the query
-- columns from the event. A writer may also supply sequence / prev_hash /
-- event_digest / entry_hash as a cross-check; the insert fails if any of them differs
-- from what the database computes. UPDATE, DELETE and TRUNCATE are rejected.
--
-- Unqualified names resolve through the caller's search_path, so the whole log can be
-- installed into any schema.

CREATE TABLE audit_events (
    sequence        bigint      PRIMARY KEY
                                CHECK (sequence BETWEEN 1 AND 9007199254740991),
    event_id        uuid        NOT NULL UNIQUE,
    occurred_at     timestamptz NOT NULL,
    recorded_at     timestamptz NOT NULL,
    actor_type      text        NOT NULL,
    actor_id        text        NOT NULL,
    action          text        NOT NULL,
    resource_type   text        NOT NULL,
    resource_id     text        NOT NULL,
    outcome         text        NOT NULL,
    source          text        NOT NULL,
    tenant_id       text,
    canonical_event text        NOT NULL,
    event           jsonb       GENERATED ALWAYS AS (canonical_event::jsonb) STORED,
    prev_hash       text        NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    event_digest    text        NOT NULL CHECK (event_digest ~ '^[0-9a-f]{64}$'),
    entry_hash      text        NOT NULL UNIQUE CHECK (entry_hash ~ '^[0-9a-f]{64}$')
);

COMMENT ON TABLE audit_events IS
    'Append-only, hash-chained audit log. Insert canonical_event only; see 0001_audit_log.sql.';
COMMENT ON COLUMN audit_events.canonical_event IS
    'RFC 8785 canonical JSON of the normalised event: the exact text that is hashed.';
COMMENT ON COLUMN audit_events.recorded_at IS
    'When the database stored the event. Informational; not covered by the hash chain.';

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_type, actor_id);
CREATE INDEX audit_events_resource_idx ON audit_events (resource_type, resource_id);
CREATE INDEX audit_events_action_idx ON audit_events (action);
CREATE INDEX audit_events_tenant_idx ON audit_events (tenant_id) WHERE tenant_id IS NOT NULL;


-- SHA-256 over a domain tag and UTF-8 text, as 64 lowercase hex characters.
CREATE FUNCTION audit_sha256_hex(tag text, body text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$ SELECT encode(sha256(convert_to(tag || body, 'UTF8')), 'hex') $$;


CREATE FUNCTION audit_events_before_insert() RETURNS trigger
    LANGUAGE plpgsql VOLATILE
    AS $$
DECLARE
    doc       jsonb;
    last_seq  bigint;
    last_hash text;
    digest    text;
    link      text;
BEGIN
    -- Serialise writers with a transaction-scoped advisory lock keyed on this table's
    -- OID (a table lock here would deadlock against concurrent inserters). Under
    -- READ COMMITTED the next query then sees the newest committed head; rows inserted
    -- earlier in the same statement are visible too.
    PERFORM pg_advisory_xact_lock(TG_RELID::bigint);

    SELECT e.sequence, e.entry_hash INTO last_seq, last_hash
        FROM audit_events AS e ORDER BY e.sequence DESC LIMIT 1;
    IF NOT FOUND THEN
        last_seq := 0;
        last_hash := repeat('0', 64);
    END IF;

    doc := NEW.canonical_event::jsonb;
    IF jsonb_typeof(doc) <> 'object' THEN
        RAISE EXCEPTION 'canonical_event must be a JSON object'
            USING ERRCODE = 'check_violation';
    END IF;

    digest := audit_sha256_hex(
        'tamper-evident-audit:event:v1' || chr(10), NEW.canonical_event);
    -- JCS of {"event_digest", "prev_hash", "sequence"}: keys sorted, hex strings and an
    -- integer need no escaping, so the canonical text can be built directly.
    link := audit_sha256_hex(
        'tamper-evident-audit:link:v1' || chr(10),
        format('{"event_digest":"%s","prev_hash":"%s","sequence":%s}',
               digest, last_hash, last_seq + 1));

    IF NEW.sequence IS NOT NULL AND NEW.sequence <> last_seq + 1 THEN
        RAISE EXCEPTION 'sequence % does not follow the chain head %', NEW.sequence, last_seq
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.prev_hash IS NOT NULL AND NEW.prev_hash <> last_hash THEN
        RAISE EXCEPTION 'prev_hash does not match the chain head'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.event_digest IS NOT NULL AND NEW.event_digest <> digest THEN
        RAISE EXCEPTION 'event_digest does not match canonical_event'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.entry_hash IS NOT NULL AND NEW.entry_hash <> link THEN
        RAISE EXCEPTION 'entry_hash does not match the computed link'
            USING ERRCODE = 'check_violation';
    END IF;

    NEW.sequence      := last_seq + 1;
    NEW.prev_hash     := last_hash;
    NEW.event_digest  := digest;
    NEW.entry_hash    := link;
    NEW.recorded_at   := clock_timestamp();
    NEW.event_id      := (doc ->> 'event_id')::uuid;
    NEW.occurred_at   := (doc ->> 'occurred_at')::timestamptz;
    NEW.actor_type    := doc #>> '{actor,type}';
    NEW.actor_id      := doc #>> '{actor,id}';
    NEW.action        := doc ->> 'action';
    NEW.resource_type := doc #>> '{resource,type}';
    NEW.resource_id   := doc #>> '{resource,id}';
    NEW.outcome       := doc ->> 'outcome';
    NEW.source        := doc #>> '{context,source}';
    NEW.tenant_id     := doc #>> '{context,tenant_id}';
    RETURN NEW;
END
$$;

CREATE TRIGGER audit_events_chain
    BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_before_insert();


CREATE FUNCTION audit_events_reject_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only: % is not allowed', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_change();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_change();

REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM PUBLIC;
