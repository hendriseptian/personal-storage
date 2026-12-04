-- Temporary public share links for PERSONAL STORAGE.
-- Additive only: existing folders, files, and Telegram references are untouched.
CREATE TABLE IF NOT EXISTS project_share_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_project_share_links_expiry
  ON project_share_links(expires_at, revoked_at);

CREATE TABLE IF NOT EXISTS project_share_link_files (
  share_id INTEGER NOT NULL,
  file_id INTEGER NOT NULL,
  PRIMARY KEY (share_id, file_id),
  FOREIGN KEY (share_id) REFERENCES project_share_links(id) ON DELETE CASCADE,
  FOREIGN KEY (file_id) REFERENCES project_files(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_project_share_link_files_file
  ON project_share_link_files(file_id);
