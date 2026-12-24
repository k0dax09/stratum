WITH target AS (
           SELECT t.id,t.device_id,t.status,t.attempt
           FROM tasks t JOIN batches b ON b.id=t.batch_id WHERE b.group_id=?1
           AND ((json_extract(b.action,'$.type') IN ('module_install','module_replace')
                 AND json_extract(b.action,'$.release.release.id')=?2)
                OR (json_extract(b.action,'$.type') IN ('module_remove','module_status')
                 AND json_extract(b.action,'$.id')=?2)))
         SELECT d.id,d.last_seen_at,l.id,l.status,o.id,e.at,b.action,o.detail
         FROM groups g LEFT JOIN devices d ON d.group_id=g.id AND (?3 IS NULL OR d.id=?3)
         LEFT JOIN tasks l ON l.id=(SELECT max(tt.id) FROM target tt WHERE tt.device_id=d.id)
         LEFT JOIN events e ON e.id=(
           SELECT ev.id FROM target tt JOIN events ev ON ev.group_id=g.id
             AND ev.event='task.applied' AND ev.actor='agent/' || tt.device_id
             AND ev.object=CAST(tt.id AS TEXT) AND ev.attempt=tt.attempt
           WHERE tt.device_id=d.id AND tt.status='applied' ORDER BY ev.id DESC LIMIT 1)
         LEFT JOIN tasks o ON o.device_id=d.id AND o.id=CAST(e.object AS INTEGER)
         LEFT JOIN batches b ON b.id=o.batch_id AND b.group_id=g.id
         WHERE g.id=?1 ORDER BY d.id
