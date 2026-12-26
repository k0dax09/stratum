-- Historical inventory receipt, ordered by received event ID. Scope both
-- task and event to the selected group and preserve exact textual object,
-- actor, attempt and applied-status matching.
WITH target AS MATERIALIZED (
    SELECT t.id,t.device_id,t.attempt,CAST(t.id AS TEXT) AS event_object
    FROM devices selected CROSS JOIN tasks t ON t.device_id=selected.id
    JOIN batches b ON b.id=t.batch_id
    WHERE selected.group_id=?1 AND b.group_id=?1 AND t.status='applied'
      AND json_extract(b.action,'$.type')='inventory'
), receipts AS (
    -- A single group history scan, rather than a correlated scan for every
    -- historical task. No applied inventory means no event scan at all.
    SELECT tt.device_id,max(ev.id) AS event_id
    FROM (SELECT 1 WHERE EXISTS (SELECT 1 FROM target)) gate
    CROSS JOIN events ev
    CROSS JOIN target tt ON ev.object=tt.event_object
      AND ev.actor='agent/' || tt.device_id AND ev.attempt=tt.attempt
    WHERE ev.group_id=?1 AND ev.event='task.applied'
    GROUP BY tt.device_id
)
SELECT d.id,d.last_seen_at,e.at,t.detail
FROM groups g LEFT JOIN devices d ON d.group_id=g.id
LEFT JOIN receipts r ON r.device_id=d.id
LEFT JOIN events e ON e.id=r.event_id
LEFT JOIN tasks t ON t.device_id=d.id AND t.id=CAST(e.object AS INTEGER)
WHERE g.id=?1 ORDER BY d.id
