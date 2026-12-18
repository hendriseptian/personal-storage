-- Personal Storage Archive support (soft archive; Telegram files are never deleted).
ALTER TABLE project_files ADD COLUMN archived_at TEXT;
ALTER TABLE project_folders ADD COLUMN archived_at TEXT;
CREATE INDEX IF NOT EXISTS idx_project_files_archived ON project_files(archived_at, folder_id);
CREATE INDEX IF NOT EXISTS idx_project_folders_archived ON project_folders(archived_at, folder_path);
