-- The historical task and receipt are independent: a late receipt can
-- belong to an older task. Keep exact textual object matching (not numeric
-- coercion), actor, group and attempt. Materialize the scoped target once.
WITH target AS MATERIALIZED (
    SELECT t.id,t.device_id,t.status,t.attempt,CAST(t.id AS TEXT) AS event_object
    FROM devices selected CROSS JOIN tasks t ON t.device_id=selected.id
    JOIN batches b ON b.id=t.batch_id
    WHERE selected.group_id=?1 AND (?3 IS NULL OR selected.id=?3) AND b.group_id=?1
      AND ((json_extract(b.action,'$.type') IN ('module_install','module_replace')
            AND json_extract(b.action,'$.release.release.id')=?2)
           OR (json_extract(b.action,'$.type') IN ('module_remove','module_status')
               AND json_extract(b.action,'$.id')=?2))
), latest AS (
    SELECT device_id,max(id) AS task_id FROM target GROUP BY device_id
), single_receipt AS (
    -- For a point lookup, the existing reverse group index can stop on the
    -- newest matching event. An empty/non-applied target skips this lookup.
    -- Exact text and attempt still gate it; an unmatched history is scanned
    -- once, not once per historical task.
    SELECT ?3 AS device_id, CASE WHEN EXISTS (SELECT 1 FROM target WHERE status='applied') THEN (
        SELECT ev.id FROM events ev
        WHERE ev.group_id=?1 AND ev.event='task.applied' AND ev.actor='agent/' || ?3
          AND EXISTS (SELECT 1 FROM target tt WHERE tt.status='applied'
                      AND tt.event_object=ev.object AND tt.attempt=ev.attempt)
        ORDER BY ev.id DESC LIMIT 1
    ) END AS event_id WHERE ?3 IS NOT NULL
), group_receipts AS (
    -- Gate skips event history if nothing applied in the selected scope.
    -- One events-by-group scan, then a transient exact-text target lookup.
    -- CROSS JOIN fixes the outer loop order for SQLite's query planner.
    SELECT tt.device_id,max(ev.id) AS event_id
    FROM (SELECT 1 WHERE ?3 IS NULL AND EXISTS (SELECT 1 FROM target WHERE status='applied')) gate
    CROSS JOIN events ev
    CROSS JOIN target tt ON ev.object=tt.event_object
        AND ev.actor='agent/' || tt.device_id AND ev.attempt=tt.attempt
    WHERE ev.group_id=?1 AND ev.event='task.applied' AND tt.status='applied'
    GROUP BY tt.device_id
), receipts AS (
    SELECT * FROM single_receipt UNION ALL SELECT * FROM group_receipts
)
SELECT d.id,d.last_seen_at,l.id,l.status,o.id,e.at,b.action,o.detail
FROM groups g LEFT JOIN devices d ON d.group_id=g.id AND (?3 IS NULL OR d.id=?3)
LEFT JOIN latest lt ON lt.device_id=d.id
LEFT JOIN tasks l ON l.id=lt.task_id
LEFT JOIN receipts r ON r.device_id=d.id
LEFT JOIN events e ON e.id=r.event_id
LEFT JOIN tasks o ON o.device_id=d.id AND o.id=CAST(e.object AS INTEGER)
LEFT JOIN batches b ON b.id=o.batch_id AND b.group_id=g.id
WHERE g.id=?1 ORDER BY d.id
