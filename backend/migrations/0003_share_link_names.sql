-- Add human-readable names to share links without changing existing share tokens.
CREATE TABLE IF NOT EXISTS project_share_link_meta (
  share_id INTEGER PRIMARY KEY,
  display_name TEXT NOT NULL,
  FOREIGN KEY (share_id) REFERENCES project_share_links(id) ON DELETE CASCADE
);
