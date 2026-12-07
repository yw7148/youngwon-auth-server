CREATE TABLE auth_users (
    id NUMBER(19) GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    google_sub VARCHAR2(255 CHAR) NOT NULL,
    email VARCHAR2(320 CHAR) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
    last_login_at TIMESTAMP WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT uk_auth_users_google_sub UNIQUE (google_sub)
);

CREATE TABLE auth_roles (
    id NUMBER(19) GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name VARCHAR2(32 CHAR) NOT NULL,
    CONSTRAINT uk_auth_roles_name UNIQUE (name)
);

CREATE TABLE auth_user_roles (
    user_id NUMBER(19) NOT NULL,
    role_id NUMBER(19) NOT NULL,
    CONSTRAINT pk_auth_user_roles PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_auth_user_roles_user FOREIGN KEY (user_id) REFERENCES auth_users (id) ON DELETE CASCADE,
    CONSTRAINT fk_auth_user_roles_role FOREIGN KEY (role_id) REFERENCES auth_roles (id)
);

CREATE INDEX ix_auth_user_roles_role ON auth_user_roles (role_id);

INSERT INTO auth_roles (name) VALUES ('USER');
INSERT INTO auth_roles (name) VALUES ('ADMIN');
