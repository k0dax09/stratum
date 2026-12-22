-- Experimental server-only bootstrap; apply once to an empty test database.
BEGIN;
CREATE TABLE stratum_schema_migrations (
    version INTEGER PRIMARY KEY
);
CREATE TABLE groups (
    id TEXT COLLATE "C" PRIMARY KEY
);
CREATE TABLE group_packages (
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id),
    name TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (group_id, name)
);
CREATE TABLE devices (
    id TEXT COLLATE "C" PRIMARY KEY,
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id),
    last_seen_at BIGINT
);
CREATE TABLE identities (
    digest BYTEA PRIMARY KEY,
    id TEXT COLLATE "C" NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('agent', 'viewer', 'operator')),
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id)
);
CREATE UNIQUE INDEX operator_identity_names ON identities(id) WHERE role <> 'agent';
-- Retain old agent digests so revocation/reissue does not free a credential.
CREATE INDEX agent_identity_names ON identities(id) WHERE role = 'agent';
CREATE TABLE invitations (
    digest BYTEA PRIMARY KEY,
    device_id TEXT COLLATE "C" NOT NULL,
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id),
    expires_at BIGINT NOT NULL,
    redeemed_digest BYTEA REFERENCES identities(digest)
);
CREATE TABLE revoked_agent_keys (
    digest BYTEA PRIMARY KEY REFERENCES identities(digest)
);
CREATE TABLE key_reissue_invitations (
    digest BYTEA PRIMARY KEY REFERENCES invitations(digest),
    superseded SMALLINT NOT NULL DEFAULT 0 CHECK (superseded IN (0, 1))
);
CREATE TABLE batches (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor TEXT COLLATE "C" NOT NULL,
    request_key TEXT COLLATE "C" NOT NULL,
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id),
    -- Keep canonical typed JSON text and compare as text, as SQLite does.
    action TEXT COLLATE "C" NOT NULL,
    UNIQUE (actor, request_key)
);
CREATE TABLE tasks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    batch_id BIGINT NOT NULL REFERENCES batches(id),
    device_id TEXT COLLATE "C" NOT NULL REFERENCES devices(id),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'applied', 'failed')),
    attempt BIGINT NOT NULL DEFAULT 0,
    lease_until BIGINT,
    detail TEXT,
    UNIQUE (batch_id, device_id)
);
CREATE INDEX tasks_by_device ON tasks (device_id, status, id);
CREATE TABLE events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id TEXT COLLATE "C" NOT NULL REFERENCES groups(id),
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    object TEXT NOT NULL,
    attempt BIGINT,
    at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM clock_timestamp()))::bigint)
);
CREATE INDEX events_by_group ON events (group_id, id);
INSERT INTO stratum_schema_migrations(version) VALUES (1);
COMMIT;
