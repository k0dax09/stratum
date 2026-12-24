-- Optional physical optimization, not a logical schema version.
-- Kept separate from schema.sql so historical snapshots remain canonical.
CREATE INDEX IF NOT EXISTS devices_by_group ON devices(group_id COLLATE BINARY, id COLLATE BINARY);
