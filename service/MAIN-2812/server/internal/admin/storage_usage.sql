-- Offline, after D1 and m2.LedgerDDL. The view owner needs a complete,
-- unfiltered source snapshot. D1 readers only need this projection.
-- No source identifiers or per-object rows cross the view boundary.
CREATE VIEW d1.storage_usage WITH (security_barrier=true) AS
SELECT b.environment,b.owner_id,b.generation,
       CASE WHEN totals.valid AND totals.used + totals.held <= 9007199254740991
            THEN totals.used::bigint END AS used_bytes,
       CASE WHEN totals.valid AND totals.used + totals.held <= 9007199254740991
            THEN totals.held::bigint END AS held_bytes
FROM m2.quota_books b
JOIN d1.control d ON d.singleton AND d.environment=b.environment
CROSS JOIN LATERAL (
    SELECT coalesce(bool_and(ok), true) AS valid,
           coalesce(sum(bytes) FILTER (WHERE charged),0) AS used,
           coalesce(sum(bytes) FILTER (WHERE NOT charged AND held),0) AS held
    FROM (
        -- Compare only active holds with the charge or one another.
        -- An expired malformed hold still invalidates the snapshot.
        SELECT object_id,
               bool_or(charge) AS charged,
               bool_or(active AND NOT charge) AS held,
               min(byte_count) FILTER (WHERE active) AS bytes,
               bool_and(sane) AND
               count(*) FILTER (WHERE active AND NOT charge) <= 1 AND
               count(DISTINCT byte_count) FILTER (WHERE active) <= 1 AND
               count(DISTINCT kind) FILTER (WHERE active) <= 1 AS ok
        FROM (
            SELECT object_id,kind,byte_count,true AS charge,true AS active,
                   object_id<>'' AND ref_id<>'' AND kind<>'' AND byte_count>0
                   AND (sent_at,sent_tail) > (timestamptz '0001-01-01 00:00:00+00',0)
                   AND (sent_at,sent_tail) <= (transaction_timestamp(),0)
                   AND sent_tail BETWEEN 0 AND 999 AS sane
            FROM m2.quota_charges
            WHERE environment=b.environment AND owner_id=b.owner_id AND generation=b.generation
            UNION ALL
            SELECT object_id,kind,byte_count,false,
                   (valid_until,until_tail) > (transaction_timestamp(),0),
                   object_id<>'' AND hold_id<>'' AND byte_count BETWEEN 1 AND 2000000000
                   AND kind IN ('image','video','voice','file')
                   AND (valid_until,until_tail) > (timestamptz '0001-01-01 00:00:00+00',0)
                   AND until_tail BETWEEN 0 AND 999
            FROM m2.quota_holds
            WHERE environment=b.environment AND owner_id=b.owner_id AND generation=b.generation
        ) items
        GROUP BY object_id
    ) per_object
) totals
WHERE b.revision BETWEEN 1 AND 9007199254740991;
REVOKE ALL ON d1.storage_usage FROM PUBLIC;
