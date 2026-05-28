ALTER TABLE scan_results
ADD COLUMN IF NOT EXISTS final_url TEXT,
ADD COLUMN IF NOT EXISTS is_shortened BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS resolve_failed BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS is_redirected BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS redirect_count INTEGER DEFAULT 0,
ADD COLUMN IF NOT EXISTS redirect_chain JSONB DEFAULT '[]'::jsonb,
ADD COLUMN IF NOT EXISTS resolver_status_code INTEGER,
ADD COLUMN IF NOT EXISTS resolver_error TEXT,
ADD COLUMN IF NOT EXISTS resolver_duration_ms INTEGER;

ALTER TABLE scan_results
ALTER COLUMN redirect_chain
TYPE JSONB
USING
CASE
    WHEN redirect_chain IS NULL THEN '[]'::jsonb
    WHEN redirect_chain::text = '' THEN '[]'::jsonb
    ELSE redirect_chain::jsonb
END;

UPDATE scan_results
SET redirect_chain = '[]'::jsonb
WHERE redirect_chain IS NULL;