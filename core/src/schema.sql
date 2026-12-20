PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE IF NOT EXISTS group_packages (
    group_id TEXT NOT NULL REFERENCES groups(id),
    name TEXT NOT NULL,
    PRIMARY KEY (group_id, name)
);
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY NOT NULL,
    group_id TEXT NOT NULL REFERENCES groups(id),
    last_seen_at INTEGER
);
CREATE TABLE IF NOT EXISTS identities (
    digest BLOB PRIMARY KEY NOT NULL,
    id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('agent', 'viewer', 'operator')),
    group_id TEXT NOT NULL REFERENCES groups(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS operator_identity_names ON identities(id) WHERE role != 'agent';
-- Keep revoked agent identities so their credentials remain reserved after replacement.
CREATE INDEX IF NOT EXISTS agent_identity_names ON identities(id) WHERE role = 'agent';
DROP INDEX IF EXISTS identity_names;
CREATE TABLE IF NOT EXISTS invitations (
    digest BLOB PRIMARY KEY NOT NULL,
    device_id TEXT NOT NULL,
    group_id TEXT NOT NULL REFERENCES groups(id),
    expires_at INTEGER NOT NULL,
    redeemed_digest BLOB REFERENCES identities(digest)
);
CREATE TABLE IF NOT EXISTS revoked_agent_keys (
    digest BLOB PRIMARY KEY NOT NULL REFERENCES identities(digest)
);
CREATE TABLE IF NOT EXISTS key_reissue_invitations (
    digest BLOB PRIMARY KEY NOT NULL REFERENCES invitations(digest),
    superseded INTEGER NOT NULL DEFAULT 0 CHECK (superseded IN (0, 1))
);
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    request_key TEXT NOT NULL,
    group_id TEXT NOT NULL REFERENCES groups(id),
    action TEXT NOT NULL,
    UNIQUE (actor, request_key)
);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL REFERENCES batches(id),
    device_id TEXT NOT NULL REFERENCES devices(id),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'applied', 'failed')),
    attempt INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER,
    detail TEXT,
    UNIQUE (batch_id, device_id)
);
CREATE INDEX IF NOT EXISTS tasks_by_device ON tasks (device_id, status, id);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    group_id TEXT NOT NULL REFERENCES groups(id),
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    object TEXT NOT NULL,
    attempt INTEGER,
    at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX IF NOT EXISTS events_by_group ON events (group_id, id);
