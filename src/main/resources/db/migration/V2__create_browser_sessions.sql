CREATE TABLE auth_browser_sessions (
    session_id VARCHAR2(22 CHAR) PRIMARY KEY,
    user_id NUMBER(19) NOT NULL,
    secret_hash RAW(32) NOT NULL,
    previous_hash RAW(32),
    previous_until NUMBER(19) NOT NULL,
    rotate_after NUMBER(19) NOT NULL,
    idle_until NUMBER(19) NOT NULL,
    expires_at NUMBER(19) NOT NULL,
    CONSTRAINT fk_auth_browser_sessions_user FOREIGN KEY (user_id) REFERENCES auth_users (id) ON DELETE CASCADE
);

CREATE INDEX ix_auth_browser_sessions_user ON auth_browser_sessions (user_id);
CREATE INDEX ix_auth_browser_sessions_idle ON auth_browser_sessions (idle_until);
