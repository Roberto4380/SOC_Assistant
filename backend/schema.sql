PRAGMA foreign_keys = ON;

-- 1. SEGNALAZIONI DI SICUREZZA
CREATE TABLE IF NOT EXISTS security_alert (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'in_progress', 'closed')),
    source TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 2. RISORSE AZIENDALI
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    ip_address TEXT,
    operating_system TEXT,
    criticality TEXT NOT NULL
        CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    environment TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 3. INDICATORI DI COMPROMISSIONE
CREATE TABLE IF NOT EXISTS indicatori_compromissione (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL
        CHECK (ioc_type IN ('ip', 'domain', 'hash', 'url')),
    ioc_value TEXT NOT NULL UNIQUE,
    reputation TEXT NOT NULL DEFAULT 'unknown'
        CHECK (reputation IN ('unknown', 'benign', 'suspicious', 'malicious')),
    description TEXT,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT
);

-- 4. EVENTI DI SICUREZZA
CREATE TABLE IF NOT EXISTS eventi_sicurezza (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    asset_id INTEGER,
    event_type TEXT NOT NULL,
    source TEXT,
    event_time TEXT NOT NULL,
    details TEXT,
    FOREIGN KEY (alert_id)
        REFERENCES security_alert(id) ON DELETE SET NULL,
    FOREIGN KEY (asset_id)
        REFERENCES assets(id) ON DELETE SET NULL
);

-- 5. INCIDENTI DI SICUREZZA
CREATE TABLE IF NOT EXISTS incidenti_sicurezza (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_code TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved', 'closed')),
    resolution TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 6. RELAZIONE TRA SEGNALAZIONI E RISORSE
CREATE TABLE IF NOT EXISTS alert_assets (
    alert_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    PRIMARY KEY (alert_id, asset_id),
    FOREIGN KEY (alert_id)
        REFERENCES security_alert(id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id)
        REFERENCES assets(id) ON DELETE CASCADE
);

-- 7. RELAZIONE TRA SEGNALAZIONI E INDICATORI
CREATE TABLE IF NOT EXISTS alert_indicatori_compromissione (
    alert_id INTEGER NOT NULL,
    ioc_id INTEGER NOT NULL,
    PRIMARY KEY (alert_id, ioc_id),
    FOREIGN KEY (alert_id)
        REFERENCES security_alert(id) ON DELETE CASCADE,
    FOREIGN KEY (ioc_id)
        REFERENCES indicatori_compromissione(id) ON DELETE CASCADE
);

-- 8. RELAZIONE TRA SEGNALAZIONI E INCIDENTI
CREATE TABLE IF NOT EXISTS alert_incidenti (
    incident_id INTEGER NOT NULL,
    alert_id INTEGER NOT NULL,
    PRIMARY KEY (incident_id, alert_id),
    FOREIGN KEY (incident_id)
        REFERENCES incidenti_sicurezza(id) ON DELETE CASCADE,
    FOREIGN KEY (alert_id)
        REFERENCES security_alert(id) ON DELETE CASCADE
);

-- INDICI PER OTTIMIZZARE LE RICERCHE
CREATE INDEX IF NOT EXISTS idx_alert_severity
    ON security_alert(severity);

CREATE INDEX IF NOT EXISTS idx_alert_status
    ON security_alert(status);

CREATE INDEX IF NOT EXISTS idx_eventi_time
    ON eventi_sicurezza(event_time);

CREATE INDEX IF NOT EXISTS idx_eventi_asset
    ON eventi_sicurezza(asset_id);

CREATE INDEX IF NOT EXISTS idx_ioc_value
    ON indicatori_compromissione(ioc_value);

CREATE INDEX IF NOT EXISTS idx_incidenti_status
    ON incidenti_sicurezza(status);
