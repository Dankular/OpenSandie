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
    mitre_techniques JSONB DEFAULT '[]',
    process_tree JSONB DEFAULT '[]',
    registry_changes JSONB DEFAULT '[]',
    file_drops JSONB DEFAULT '[]',
    threat_intel JSONB DEFAULT '{}',
    submitted_by VARCHAR(128) DEFAULT 'anonymous',
    os_image VARCHAR(256) DEFAULT 'windows10.qcow2',
    vm_id VARCHAR(64),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    vm_config JSONB DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS events (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    event_type VARCHAR(64),
    event_data JSONB,
    mitre_matches JSONB DEFAULT '[]',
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
    last_seen TIMESTAMPTZ DEFAULT NOW(),
    analysis_count INT DEFAULT 1,
    tags TEXT[] DEFAULT '{}',
    threat_intel JSONB DEFAULT '{}'
);

-- User authentication
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(128) UNIQUE NOT NULL,
    password_hash VARCHAR(256) NOT NULL,
    role VARCHAR(32) DEFAULT 'analyst',
    api_key VARCHAR(64) UNIQUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    last_login TIMESTAMPTZ
);

-- Process tree records
CREATE TABLE IF NOT EXISTS process_trees (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    pid INT NOT NULL,
    ppid INT DEFAULT 0,
    process_name VARCHAR(512),
    image_path VARCHAR(1024),
    cmdline TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    terminated_at TIMESTAMPTZ
);

-- File drops collected from guest
CREATE TABLE IF NOT EXISTS file_drops (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    filename VARCHAR(512),
    full_path VARCHAR(1024),
    file_size BIGINT,
    sha256 VARCHAR(64),
    sha1 VARCHAR(40),
    md5 VARCHAR(32),
    yara_matches JSONB DEFAULT '[]',
    pid INT,
    collected_at TIMESTAMPTZ DEFAULT NOW()
);

-- Registry changes
CREATE TABLE IF NOT EXISTS registry_changes (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    change_type VARCHAR(32),
    registry_key TEXT,
    registry_value TEXT,
    pid INT,
    is_persistence BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Memory dumps
CREATE TABLE IF NOT EXISTS memory_dumps (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(32) REFERENCES sessions(session_id),
    dump_path VARCHAR(1024),
    dump_size BIGINT,
    yara_matches JSONB DEFAULT '[]',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Threat intelligence cache
CREATE TABLE IF NOT EXISTS threat_intel_cache (
    id SERIAL PRIMARY KEY,
    indicator_type VARCHAR(32) NOT NULL,
    indicator_value VARCHAR(256) NOT NULL,
    source VARCHAR(64),
    result JSONB,
    cached_at TIMESTAMPTZ DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    UNIQUE(indicator_type, indicator_value, source)
);

-- Email submissions
CREATE TABLE IF NOT EXISTS email_submissions (
    id SERIAL PRIMARY KEY,
    sender VARCHAR(256),
    subject VARCHAR(512),
    message_id VARCHAR(256),
    attachment_count INT DEFAULT 0,
    session_ids TEXT[] DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- VM pool tracking
CREATE TABLE IF NOT EXISTS vm_instances (
    id SERIAL PRIMARY KEY,
    vm_id VARCHAR(64) UNIQUE NOT NULL,
    session_id VARCHAR(32),
    state VARCHAR(32) DEFAULT 'idle',
    os_image VARCHAR(256),
    vnc_port INT,
    ram_mb INT DEFAULT 4096,
    cpus INT DEFAULT 2,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    released_at TIMESTAMPTZ
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_sessions_sha256 ON sessions(sha256);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_submitted_by ON sessions(submitted_by);
CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_samples_sha256 ON samples(sha256);
CREATE INDEX IF NOT EXISTS idx_samples_tags ON samples USING GIN(tags);
CREATE INDEX IF NOT EXISTS idx_process_trees_session ON process_trees(session_id);
CREATE INDEX IF NOT EXISTS idx_file_drops_session ON file_drops(session_id);
CREATE INDEX IF NOT EXISTS idx_file_drops_sha256 ON file_drops(sha256);
CREATE INDEX IF NOT EXISTS idx_registry_changes_session ON registry_changes(session_id);
CREATE INDEX IF NOT EXISTS idx_memory_dumps_session ON memory_dumps(session_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_indicator ON threat_intel_cache(indicator_type, indicator_value);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_api_key ON users(api_key);
CREATE INDEX IF NOT EXISTS idx_vm_instances_state ON vm_instances(state);

-- Enable trigram extension for fuzzy search (if available)
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Full-text search on samples
CREATE INDEX IF NOT EXISTS idx_samples_filename_trgm ON samples USING GIN(filename gin_trgm_ops);
