-- PERSONAL VAULT project storage tables; safe alongside HENS ASSIST vault_* tables.
CREATE TABLE IF NOT EXISTS project_folders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  parent_id INTEGER,
  folder_name TEXT NOT NULL,
  folder_path TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(parent_id) REFERENCES project_folders(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_project_folders_parent ON project_folders(parent_id);

CREATE TABLE IF NOT EXISTS project_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  folder_id INTEGER,
  original_filename TEXT NOT NULL,
  relative_path TEXT NOT NULL,
  telegram_file_id TEXT NOT NULL,
  telegram_file_unique_id TEXT,
  telegram_chat_id TEXT NOT NULL,
  telegram_message_id INTEGER NOT NULL,
  message_thread_id INTEGER,
  mime_type TEXT,
  file_size INTEGER NOT NULL DEFAULT 0,
  caption TEXT,
  status TEXT NOT NULL DEFAULT 'stored',
  ai_status TEXT NOT NULL DEFAULT 'pending',
  uploaded_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(folder_id) REFERENCES project_folders(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_project_files_folder ON project_files(folder_id);
CREATE INDEX IF NOT EXISTS idx_project_files_uploaded ON project_files(uploaded_at DESC);
CREATE INDEX IF NOT EXISTS idx_project_files_name ON project_files(original_filename);

CREATE TABLE IF NOT EXISTS project_upload_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_name TEXT,
  source_folder_name TEXT,
  total_files INTEGER NOT NULL DEFAULT 0,
  uploaded_files INTEGER NOT NULL DEFAULT 0,
  failed_files INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  uploaded_bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  started_at TEXT,
  finished_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS project_upload_errors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER,
  relative_path TEXT NOT NULL,
  error_message TEXT NOT NULL,
  attempt_count INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'failed',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(job_id) REFERENCES project_upload_jobs(id) ON DELETE CASCADE
);
INSERT OR IGNORE INTO project_folders(parent_id,folder_name,folder_path)
VALUES(NULL,'PROJECT STORAGE','PROJECT STORAGE');

-- Human-readable names for share links.
CREATE TABLE IF NOT EXISTS project_share_link_meta (
  share_id INTEGER PRIMARY KEY,
  display_name TEXT NOT NULL,
  FOREIGN KEY (share_id) REFERENCES project_share_links(id) ON DELETE CASCADE
);
