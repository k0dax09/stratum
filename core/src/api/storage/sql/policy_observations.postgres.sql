-- Match the SQLite trust observation contract, without per-device history scans.
WITH target AS MATERIALIZED (
    SELECT t.id,t.device_id,t.attempt,CAST(t.id AS TEXT) AS event_object
    FROM devices selected JOIN tasks t ON t.device_id=selected.id
    JOIN batches b ON b.id=t.batch_id
    WHERE selected.group_id=$1 AND b.group_id=$1 AND t.status='applied'
      AND b.action::json ->> 'type'='inventory'
), receipts AS (
    SELECT DISTINCT ON (tt.device_id) tt.device_id,tt.id AS task_id,ev.at
    FROM (SELECT 1 WHERE EXISTS (SELECT 1 FROM target)) gate
    CROSS JOIN events ev
    JOIN target tt ON ev.object=tt.event_object
      AND ev.actor='agent/' || tt.device_id AND ev.attempt=tt.attempt
    WHERE ev.group_id=$1 AND ev.event='task.applied'
    ORDER BY tt.device_id,ev.id DESC
)
SELECT d.id,d.last_seen_at,r.at,t.detail
FROM groups g LEFT JOIN devices d ON d.group_id=g.id
LEFT JOIN receipts r ON r.device_id=d.id
LEFT JOIN tasks t ON t.id=r.task_id
WHERE g.id=$1 ORDER BY d.id
