CREATE TABLE auth_mcp_grants (
    grant_id RAW(16) PRIMARY KEY,
    user_id NUMBER(19) NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    client_id VARCHAR2(64 CHAR) NOT NULL,
    current_hash RAW(32) NOT NULL,
    idle_until NUMBER(19) NOT NULL,
    previous_hash RAW(32),
    retry_until NUMBER(19),
    sealed_response BLOB
);
CREATE INDEX ix_auth_mcp_user ON auth_mcp_grants(user_id);
CREATE INDEX ix_auth_mcp_idle ON auth_mcp_grants(idle_until);

-- Keep spent digests until the entire grant ends, including after multiple rotations.
CREATE TABLE auth_mcp_tokens (
    token_hash RAW(32) PRIMARY KEY,
    grant_id RAW(16) NOT NULL REFERENCES auth_mcp_grants(grant_id) ON DELETE CASCADE
);
CREATE INDEX ix_auth_mcp_grant ON auth_mcp_tokens(grant_id);
