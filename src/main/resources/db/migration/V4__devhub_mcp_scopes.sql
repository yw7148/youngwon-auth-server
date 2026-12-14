-- Existing grants and retries predate explicit consent and are read-only.
ALTER TABLE auth_mcp_grants ADD (
    approved_scope VARCHAR2(128 CHAR) DEFAULT 'devhub:drafts:read' NOT NULL,
    retry_scope VARCHAR2(128 CHAR) DEFAULT 'devhub:drafts:read' NOT NULL
);
