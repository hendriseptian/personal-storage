-- PERSONAL STORAGE Telegram Import inbox
-- Safe additive migration: does not alter or delete existing project data.
CREATE TABLE IF NOT EXISTS project_telegram_inbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  update_id INTEGER NOT NULL UNIQUE,
  telegram_chat_id TEXT NOT NULL,
  message_thread_id INTEGER,
  telegram_message_id INTEGER NOT NULL,
  telegram_file_id TEXT NOT NULL,
  telegram_file_unique_id TEXT,
  original_filename TEXT NOT NULL,
  mime_type TEXT,
  file_size INTEGER NOT NULL DEFAULT 0,
  caption TEXT,
  telegram_date INTEGER,
  status TEXT NOT NULL DEFAULT 'pending',
  imported_file_id INTEGER,
  received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(telegram_chat_id, telegram_message_id)
);
CREATE INDEX IF NOT EXISTS idx_project_telegram_inbox_status
  ON project_telegram_inbox(status, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_project_telegram_inbox_topic
  ON project_telegram_inbox(telegram_chat_id, message_thread_id, received_at DESC);
