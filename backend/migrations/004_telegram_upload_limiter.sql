-- Global Telegram upload pacing shared across all Personal Storage topics.
-- Additive only: existing folders, files, inbox items and Telegram messages are untouched.
CREATE TABLE IF NOT EXISTS project_telegram_upload_limiter (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  next_allowed_at INTEGER NOT NULL DEFAULT 0,
  blocked_until INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO project_telegram_upload_limiter(id,next_allowed_at,blocked_until)
VALUES(1,0,0);
