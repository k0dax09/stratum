-- Match module_observations.sqlite.sql: independent latest task and latest
-- exact receipt, one scoped target, no persistent index/schema change.
WITH target AS MATERIALIZED (
    SELECT t.id,t.device_id,t.status,t.attempt,CAST(t.id AS TEXT) AS event_object
    FROM devices selected JOIN tasks t ON t.device_id=selected.id
    JOIN batches b ON b.id=t.batch_id
    WHERE selected.group_id=$1 AND ($3::text IS NULL OR selected.id=$3) AND b.group_id=$1
      AND ((b.action::json ->> 'type' IN ('module_install','module_replace')
            AND b.action::json #>> '{release,release,id}'=$2)
           OR (b.action::json ->> 'type' IN ('module_remove','module_status')
               AND b.action::json ->> 'id'=$2))
), latest AS (
    SELECT device_id,max(id) AS task_id FROM target GROUP BY device_id
), receipts AS (
    SELECT tt.device_id,max(ev.id) AS event_id
    FROM (SELECT 1 WHERE EXISTS (SELECT 1 FROM target WHERE status='applied')) gate
    CROSS JOIN events ev
    JOIN target tt ON ev.object=tt.event_object
        AND ev.actor='agent/' || tt.device_id AND ev.attempt=tt.attempt
    WHERE ev.group_id=$1 AND ev.event='task.applied' AND tt.status='applied'
    GROUP BY tt.device_id
)
SELECT d.id,d.last_seen_at,l.id,l.status,o.id,e.at,b.action,o.detail
FROM groups g LEFT JOIN devices d ON d.group_id=g.id AND ($3::text IS NULL OR d.id=$3)
LEFT JOIN latest lt ON lt.device_id=d.id
LEFT JOIN tasks l ON l.id=lt.task_id
LEFT JOIN receipts r ON r.device_id=d.id
LEFT JOIN events e ON e.id=r.event_id
LEFT JOIN tasks o ON o.device_id=d.id AND o.id=CAST(e.object AS BIGINT)
LEFT JOIN batches b ON b.id=o.batch_id AND b.group_id=g.id
WHERE g.id=$1 ORDER BY d.id
