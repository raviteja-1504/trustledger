-- Verifiable AI provenance (src/lib/aiProvenance.ts): what a PR's commits declare about AI use, graded by whether
-- GitHub verified the commit's signature. Written by the scan worker; read by the PR page and the Trust Record.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS ai_provenance jsonb;
