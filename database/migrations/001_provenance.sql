-- Provenance persistence v1. Apply once as a trusted migration owner.
-- The runtime is a trusted service, not an authenticated end-user principal.
BEGIN;

DO $roles$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aegis_runtime'
    ) THEN
        CREATE ROLE aegis_runtime NOLOGIN NOSUPERUSER NOCREATEDB
            NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    ELSIF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'aegis_runtime'
          AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
               OR rolreplication OR rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'aegis_runtime must be a non-privileged NOLOGIN group';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members m
        JOIN pg_catalog.pg_roles r ON r.oid = m.member
        WHERE r.rolname = 'aegis_runtime'
    ) THEN
        RAISE EXCEPTION 'aegis_runtime must not be a member of any other role';
    END IF;
END;
$roles$;

CREATE SCHEMA aegis;
REVOKE ALL ON SCHEMA aegis FROM PUBLIC, aegis_runtime;

CREATE TABLE aegis.agents (
    agent_id uuid PRIMARY KEY,
    agent_key varchar(128) COLLATE "C" NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CHECK (agent_key ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
);

CREATE TABLE aegis.sessions (
    session_id uuid PRIMARY KEY,
    agent_id uuid NOT NULL REFERENCES aegis.agents (agent_id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    closed_at timestamptz,
    next_ordinal bigint NOT NULL DEFAULT 1 CHECK (next_ordinal >= 1),
    CHECK (closed_at IS NULL OR closed_at >= created_at)
);
CREATE INDEX sessions_agent_created_idx ON aegis.sessions (agent_id, created_at);

CREATE TABLE aegis.events (
    session_id uuid NOT NULL REFERENCES aegis.sessions (session_id) ON DELETE RESTRICT,
    event_id varchar(128) COLLATE "C" NOT NULL,
    ordinal bigint NOT NULL CHECK (ordinal >= 1),
    event_kind varchar(6) COLLATE "C" NOT NULL CHECK (event_kind IN ('source', 'agent', 'tool')),
    recorded_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    PRIMARY KEY (session_id, event_id),
    UNIQUE (session_id, ordinal),
    UNIQUE (session_id, event_id, ordinal),
    CHECK (event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
);

CREATE TABLE aegis.event_dependencies (
    session_id uuid NOT NULL,
    child_event_id varchar(128) COLLATE "C" NOT NULL,
    parent_event_id varchar(128) COLLATE "C" NOT NULL,
    child_ordinal bigint NOT NULL,
    parent_ordinal bigint NOT NULL,
    PRIMARY KEY (session_id, child_event_id, parent_event_id),
    FOREIGN KEY (session_id, child_event_id, child_ordinal)
        REFERENCES aegis.events (session_id, event_id, ordinal) ON DELETE RESTRICT,
    FOREIGN KEY (session_id, parent_event_id, parent_ordinal)
        REFERENCES aegis.events (session_id, event_id, ordinal) ON DELETE RESTRICT,
    CHECK (child_event_id <> parent_event_id),
    CHECK (parent_ordinal < child_ordinal)
);
CREATE INDEX dependencies_parent_idx
    ON aegis.event_dependencies (session_id, parent_event_id, child_event_id);

-- Shared validation: callers supply their own non-sensitive opaque IDs.
CREATE FUNCTION aegis.valid_opaque_id(p_id text) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
    SELECT p_id IS NOT NULL
       AND p_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'
$$;

CREATE FUNCTION aegis.register_agent(p_agent_id uuid, p_agent_key text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    IF p_agent_id IS NULL OR NOT aegis.valid_opaque_id(p_agent_key) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid agent metadata';
    END IF;
    INSERT INTO aegis.agents (agent_id, agent_key) VALUES (p_agent_id, p_agent_key);
    RETURN p_agent_id;
END;
$$;

CREATE FUNCTION aegis.create_session(p_agent_id uuid, p_session_id uuid) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM aegis.agents a WHERE a.agent_id = p_agent_id) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'agent unavailable';
    END IF;
    IF p_session_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid session ID';
    END IF;
    INSERT INTO aegis.sessions (session_id, agent_id) VALUES (p_session_id, p_agent_id);
    RETURN p_session_id;
END;
$$;

-- Closing is idempotent and uses the same lock as append_event.
CREATE FUNCTION aegis.close_session(p_agent_id uuid, p_session_id uuid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    PERFORM 1 FROM aegis.sessions s
    WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session unavailable';
    END IF;
    UPDATE aegis.sessions s
    SET closed_at = GREATEST(pg_catalog.clock_timestamp(), s.created_at)
    WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id AND s.closed_at IS NULL;
END;
$$;

CREATE FUNCTION aegis.append_event(
    p_agent_id uuid, p_session_id uuid, p_event_id text, p_event_kind text,
    p_parent_ids text[]
) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
DECLARE
    v_ordinal bigint;
    v_closed_at timestamptz;
BEGIN
    IF NOT aegis.valid_opaque_id(p_event_id)
       OR p_event_kind IS NULL
       OR p_event_kind COLLATE "C" NOT IN ('source', 'agent', 'tool')
       OR p_parent_ids IS NULL
       OR COALESCE(array_ndims(p_parent_ids), 1) <> 1
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid event metadata';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(p_parent_ids) AS p(parent_id)
        WHERE NOT aegis.valid_opaque_id(p.parent_id)
           OR p.parent_id COLLATE "C" = p_event_id COLLATE "C"
    )
       OR cardinality(p_parent_ids) <> (
           SELECT count(DISTINCT p.parent_id COLLATE "C")
           FROM unnest(p_parent_ids) AS p(parent_id)
       )
       OR (p_event_kind COLLATE "C" = 'source' AND cardinality(p_parent_ids) <> 0)
       OR (p_event_kind COLLATE "C" <> 'source' AND cardinality(p_parent_ids) = 0)
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid parent set';
    END IF;

    -- One lock serializes all writers and closure for this session. No client ordinal.
    SELECT s.next_ordinal, s.closed_at INTO v_ordinal, v_closed_at
    FROM aegis.sessions s
    WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session unavailable';
    END IF;
    IF v_closed_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'session closed';
    END IF;
    IF v_ordinal = 9223372036854775807 THEN
        RAISE EXCEPTION USING ERRCODE = '22003', MESSAGE = 'ordinal exhausted';
    END IF;
    IF EXISTS (
        SELECT 1 FROM aegis.events e WHERE e.session_id = p_session_id AND e.event_id = p_event_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'duplicate event ID';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM unnest(p_parent_ids) AS p(parent_id)
        WHERE NOT EXISTS (
            SELECT 1 FROM aegis.events e
            WHERE e.session_id = p_session_id AND e.event_id = p.parent_id
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'unknown parent ID';
    END IF;

    -- Both edge endpoints and ordinals are taken from this session's persisted events.
    INSERT INTO aegis.events (session_id, event_id, ordinal, event_kind)
    VALUES (p_session_id, p_event_id, v_ordinal, p_event_kind);
    INSERT INTO aegis.event_dependencies (
        session_id, child_event_id, parent_event_id, child_ordinal, parent_ordinal
    )
    SELECT p_session_id, p_event_id, e.event_id, v_ordinal, e.ordinal
    FROM aegis.events e
    JOIN unnest(p_parent_ids) AS p(parent_id) ON p.parent_id = e.event_id
    WHERE e.session_id = p_session_id;
    UPDATE aegis.sessions s SET next_ordinal = v_ordinal + 1
    WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id;
END;
$$;

-- Internal helper: scoped reads do not disclose whether a foreign session exists.
-- It is callable only by the function owner, never directly by the runtime.
CREATE FUNCTION aegis.assert_event_access(
    p_agent_id uuid, p_session_id uuid, p_event_id text
) RETURNS void
    LANGUAGE plpgsql
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM aegis.sessions s
        WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session unavailable';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM aegis.events e WHERE e.session_id = p_session_id AND e.event_id = p_event_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'event unavailable';
    END IF;
END;
$$;

CREATE FUNCTION aegis.get_event(
    p_agent_id uuid, p_session_id uuid, p_event_id text
) RETURNS TABLE (event_id text, event_kind text, parent_ids text[])
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    PERFORM aegis.assert_event_access(p_agent_id, p_session_id, p_event_id);
    RETURN QUERY
    SELECT e.event_id::text, e.event_kind::text,
           ARRAY(
               SELECT d.parent_event_id::text FROM aegis.event_dependencies d
               WHERE d.session_id = p_session_id AND d.child_event_id = p_event_id
               ORDER BY d.parent_event_id COLLATE "C"
           )
    FROM aegis.events e WHERE e.session_id = p_session_id AND e.event_id = p_event_id;
END;
$$;

CREATE FUNCTION aegis.ancestor_ids(
    p_agent_id uuid, p_session_id uuid, p_event_id text
) RETURNS TABLE (ancestor_id text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    PERFORM aegis.assert_event_access(p_agent_id, p_session_id, p_event_id);
    -- UNION deduplicates reached IDs, rather than enumerating all paths.
    RETURN QUERY
    WITH RECURSIVE reachable(id) AS (
        SELECT p_event_id COLLATE "C"
        UNION
        SELECT d.parent_event_id::text COLLATE "C"
        FROM reachable r JOIN aegis.event_dependencies d
            ON d.session_id = p_session_id AND d.child_event_id = r.id
    )
    SELECT r.id FROM reachable r WHERE r.id <> p_event_id ORDER BY r.id COLLATE "C";
END;
$$;

CREATE FUNCTION aegis.source_ids(
    p_agent_id uuid, p_session_id uuid, p_event_id text
) RETURNS TABLE (source_id text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
BEGIN
    PERFORM aegis.assert_event_access(p_agent_id, p_session_id, p_event_id);
    RETURN QUERY
    WITH RECURSIVE reachable(id) AS (
        SELECT p_event_id COLLATE "C"
        UNION
        SELECT d.parent_event_id::text COLLATE "C"
        FROM reachable r JOIN aegis.event_dependencies d
            ON d.session_id = p_session_id AND d.child_event_id = r.id
    )
    SELECT r.id FROM reachable r JOIN aegis.events e
        ON e.session_id = p_session_id AND e.event_id = r.id
    WHERE e.event_kind = 'source' ORDER BY r.id COLLATE "C";
END;
$$;

-- Do not expose a default PUBLIC function or any direct table privileges.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA aegis FROM PUBLIC, aegis_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA aegis FROM PUBLIC, aegis_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA aegis FROM PUBLIC, aegis_runtime;
GRANT USAGE ON SCHEMA aegis TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.register_agent(uuid, text) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.create_session(uuid, uuid) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.close_session(uuid, uuid) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.append_event(uuid, uuid, text, text, text[]) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.get_event(uuid, uuid, text) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.ancestor_ids(uuid, uuid, text) TO aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.source_ids(uuid, uuid, text) TO aegis_runtime;

COMMIT;
