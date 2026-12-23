-- Enables authenticated recovery of newly created share URLs.
-- Existing links remain valid; their original tokens cannot be reconstructed from token_hash.
ALTER TABLE project_share_link_meta ADD COLUMN token_ciphertext TEXT;
