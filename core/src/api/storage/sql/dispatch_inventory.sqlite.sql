SELECT d.id,
       (SELECT t.detail FROM tasks t JOIN batches b ON b.id=t.batch_id
        WHERE t.device_id=d.id AND b.group_id=d.group_id AND t.status='applied'
          AND json_extract(b.action, '$.type')='inventory'
        ORDER BY t.id DESC LIMIT 1)
FROM devices d
WHERE d.group_id=?1
ORDER BY d.id
