-- Distinguish Telegram file IDs received by the primary bot vs import bot.
-- Existing rows remain 'primary'; imported rows are written as 'import'.
ALTER TABLE project_files
ADD COLUMN telegram_bot_source TEXT NOT NULL DEFAULT 'primary';
