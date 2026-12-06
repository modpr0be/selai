-- Teleport routes share the network profile table. SQLite cannot change a
-- CHECK constraint in place, so rebuild the parent table while keeping the
-- host assignment rows and their foreign keys intact.
CREATE TABLE network_profiles_new (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('proxy', 'forward', 'teleport')),
  config_json TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
INSERT INTO network_profiles_new(id, kind, config_json, updated_at_ms)
  SELECT id, kind, config_json, updated_at_ms FROM network_profiles;
CREATE TABLE host_proxies_backup AS SELECT host_id, proxy_id FROM host_proxies;
DROP TABLE host_proxies;
DROP TABLE network_profiles;
ALTER TABLE network_profiles_new RENAME TO network_profiles;
CREATE INDEX network_profiles_kind ON network_profiles(kind);
CREATE TABLE host_proxies (
  host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  proxy_id TEXT NOT NULL REFERENCES network_profiles(id) ON DELETE RESTRICT
);
INSERT INTO host_proxies(host_id, proxy_id) SELECT host_id, proxy_id FROM host_proxies_backup;
DROP TABLE host_proxies_backup;
