-- Read-path indexes for Personal Storage Explorer.
-- Safe to apply more than once; no existing data is modified.
CREATE INDEX IF NOT EXISTS idx_project_files_folder_uploaded
  ON project_files(folder_id, uploaded_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_project_telegram_inbox_status_received
  ON project_telegram_inbox(status, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_project_share_links_created
  ON project_share_links(created_at DESC, id DESC);
