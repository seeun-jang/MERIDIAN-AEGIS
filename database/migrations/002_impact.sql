-- Phase 3B-1: bounded reverse traversal of declared dependencies only.
BEGIN;

CREATE FUNCTION aegis.descendant_ids(
    p_agent_id uuid, p_session_id uuid, p_event_id text
) RETURNS TABLE (descendant_id text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, aegis, pg_temp
AS $$
DECLARE
    v_ids text[];
BEGIN
    PERFORM aegis.assert_event_access(p_agent_id, p_session_id, p_event_id);
    -- Deduplicate nodes, not paths; limit before ordering/aggregating.
    WITH RECURSIVE reachable(id) AS (
        SELECT p_event_id COLLATE "C"
        UNION
        SELECT d.child_event_id::text COLLATE "C"
        FROM reachable r JOIN aegis.event_dependencies d
            ON d.session_id = p_session_id AND d.parent_event_id = r.id
    ), bounded AS MATERIALIZED (
        SELECT r.id FROM reachable r WHERE r.id <> p_event_id LIMIT 1001
    )
    SELECT COALESCE(array_agg(b.id ORDER BY b.id COLLATE "C"), ARRAY[]::text[])
        INTO v_ids FROM bounded b;
    IF cardinality(v_ids) > 1000 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1001', MESSAGE = 'impact limit exceeded';
    END IF;
    RETURN QUERY SELECT u.id FROM unnest(v_ids) AS u(id);
END;
$$;

REVOKE ALL ON FUNCTION aegis.descendant_ids(uuid, uuid, text) FROM PUBLIC, aegis_runtime;
GRANT EXECUTE ON FUNCTION aegis.descendant_ids(uuid, uuid, text) TO aegis_runtime;

COMMIT;
