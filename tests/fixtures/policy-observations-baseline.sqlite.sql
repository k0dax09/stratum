SELECT d.id,d.last_seen_at,e.at,t.detail
FROM groups g LEFT JOIN devices d ON d.group_id=g.id
LEFT JOIN events e ON e.id=(
  SELECT ev.id FROM tasks tt JOIN batches b ON b.id=tt.batch_id
  JOIN events ev ON ev.group_id=b.group_id AND ev.event='task.applied'
    AND ev.actor='agent/' || tt.device_id AND ev.object=CAST(tt.id AS TEXT)
    AND ev.attempt=tt.attempt
  WHERE tt.device_id=d.id AND b.group_id=g.id AND tt.status='applied'
    AND json_extract(b.action,'$.type')='inventory'
  ORDER BY ev.id DESC LIMIT 1)
LEFT JOIN tasks t ON t.device_id=d.id AND CAST(t.id AS TEXT)=e.object
WHERE g.id=?1 ORDER BY d.id
