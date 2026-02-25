-- OpenSandbox Database Schema

CREATE TABLE IF NOT EXISTS sessions (
    id SERIAL PRIMARY KEY,
    session_id VARCHAR(32) UNIQUE NOT NULL,
    status VARCHAR(32) DEFAULT 'submitted',
    filename VARCHAR(512),
    file_size BIGINT,
    mime_type VARCHAR(128),
    sha256 VARCHAR(64),
    sha1 VARCHAR(40),
    md5 VARCHAR(32),
    yara_matches JSONB DEFAULT '[]',
    suricata_alerts JSONB DEFAULT '[]',
    report JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    vm_config JSONB DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS events (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    event_type VARCHAR(64),
    event_data JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS samples (
    id SERIAL PRIMARY KEY,
    sha256 VARCHAR(64) UNIQUE NOT NULL,
    sha1 VARCHAR(40),
    md5 VARCHAR(32),
    filename VARCHAR(512),
    file_size BIGINT,
    mime_type VARCHAR(128),
    first_seen TIMESTAMPTZ DEFAULT NOW(),
    tags TEXT[] DEFAULT '{}'
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_sessions_sha256 ON sessions(sha256);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_samples_sha256 ON samples(sha256);
