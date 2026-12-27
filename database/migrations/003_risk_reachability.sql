-- Phase 3B-2: coherent and bounded multi-origin read-only reachability.
BEGIN;

CREATE FUNCTION aegis.risk_reachability(
    p_agent_id uuid, p_session_id uuid, p_seed_ids text[]
) RETURNS TABLE (origin_id text, reached_id text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
DECLARE
    v_origins text[];
    v_events text[];
    v_count bigint;
BEGIN
    -- STABLE uses the calling statement's snapshot for ownership, seed
    -- validation and traversal rather than separately timed seed queries.
    IF NOT EXISTS (
        SELECT 1 FROM aegis.sessions s
        WHERE s.session_id = p_session_id AND s.agent_id = p_agent_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'session unavailable';
    END IF;
    IF p_seed_ids IS NULL OR array_ndims(p_seed_ids) IS DISTINCT FROM 1
       OR cardinality(p_seed_ids) NOT BETWEEN 1 AND 16
       OR EXISTS (SELECT 1 FROM unnest(p_seed_ids) u(id) WHERE NOT aegis.valid_opaque_id(u.id))
       OR (SELECT count(DISTINCT u.id COLLATE "C") FROM unnest(p_seed_ids) u(id)) <> cardinality(p_seed_ids)
    THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid risk seed IDs';
    END IF;
    IF EXISTS (
        SELECT 1 FROM unnest(p_seed_ids) u(id)
        WHERE NOT EXISTS (
            SELECT 1 FROM aegis.events e
            WHERE e.session_id = p_session_id AND e.event_id = u.id
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'event unavailable';
    END IF;

    -- Deduplicate origin/event pairs, not paths. At most 16 origins and
    -- 1,000 distinct events (including origins), hence at most 16,000 pairs.
    -- The extra pair detects overflow; the global distinct count catches
    -- disjoint branches even below the pair cap.
    WITH RECURSIVE reachable(origin, id) AS (
        SELECT u.id COLLATE "C", u.id COLLATE "C" FROM unnest(p_seed_ids) u(id)
        UNION
        SELECT r.origin, d.child_event_id::text COLLATE "C"
        FROM reachable r JOIN aegis.event_dependencies d
            ON d.session_id = p_session_id AND d.parent_event_id = r.id
    ), bounded AS MATERIALIZED (
        SELECT r.origin, r.id FROM reachable r LIMIT 16001
    )
    SELECT array_agg(b.origin ORDER BY b.origin COLLATE "C", b.id COLLATE "C"),
           array_agg(b.id ORDER BY b.origin COLLATE "C", b.id COLLATE "C"),
           count(DISTINCT b.id COLLATE "C")
        INTO v_origins, v_events, v_count FROM bounded b;
    IF v_count > 1000 OR cardinality(v_events) > 16000 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1001', MESSAGE = 'risk scenario limit exceeded';
    END IF;
    RETURN QUERY SELECT u.origin, u.id FROM unnest(v_origins, v_events) AS u(origin, id);
END;
$$;

REVOKE ALL ON FUNCTION aegis.risk_reachability(uuid, uuid, text[]) FROM PUBLIC, aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.risk_reachability(uuid, uuid, text[]) TO aegis_runtime;

COMMIT;
