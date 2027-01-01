-- Single sign-on through OpenID Connect.
--
-- The users table has said since 0001 that an account without a password is one that signs
-- in through an identity provider, and that a break-glass account keeps working when the
-- provider does not. This is what makes both true.

CREATE TABLE sso_providers (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- Part of the address the provider sends people back to, which is registered there
    -- before anything is saved here. So an administrator chooses it, and it never changes.
    key             TEXT        NOT NULL,
    -- What the button on the sign-in page says.
    name            TEXT        NOT NULL,
    issuer          TEXT        NOT NULL,
    client_id       TEXT        NOT NULL,
    -- Sealed like a device credential. NULL is a client that has none and relies on PKCE.
    secret_enc      BYTEA,
    key_id          TEXT        NOT NULL DEFAULT '',
    enabled         BOOLEAN     NOT NULL DEFAULT TRUE,
    scopes          TEXT[]      NOT NULL DEFAULT '{openid,email,profile}',
    email_claim     TEXT        NOT NULL DEFAULT 'email',
    groups_claim    TEXT        NOT NULL DEFAULT 'groups',
    -- [{"group": "...", "role": "admin"}]. Empty leaves roles to be managed here.
    role_map        JSONB       NOT NULL DEFAULT '[]'::jsonb,
    -- The role of somebody no group matches. Empty refuses them.
    default_role    TEXT        NOT NULL DEFAULT '',
    allowed_domains TEXT[]      NOT NULL DEFAULT '{}',
    -- Accept the provider's addresses without its statement that they were verified.
    trust_email     BOOLEAN     NOT NULL DEFAULT FALSE,
    create_accounts BOOLEAN     NOT NULL DEFAULT TRUE,
    session_hours   INTEGER     NOT NULL DEFAULT 8,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by      TEXT        NOT NULL DEFAULT '',
    UNIQUE (tenant_id, key),
    CONSTRAINT sso_providers_key_chk CHECK (key ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    CONSTRAINT sso_providers_role_chk CHECK (default_role IN ('', 'admin', 'operator', 'viewer')),
    CONSTRAINT sso_providers_hours_chk CHECK (session_hours BETWEEN 1 AND 12)
);

-- Who somebody is at a provider.
--
-- The subject and not the address is what identifies a person: it is the one claim a
-- provider promises never to give to anybody else. An address is reused, when somebody
-- leaves and another with the same name joins. So the address finds an account once, on
-- the first sign-in, and from then on only the subject does.
CREATE TABLE user_identities (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id       BIGINT      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id   BIGINT      NOT NULL REFERENCES sso_providers(id) ON DELETE CASCADE,
    subject       TEXT        NOT NULL,
    -- What the provider said the address was, last time. For people to read.
    email         TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ,
    -- The person was turned away the last time, because of their groups or their address. It
    -- says nothing more once the settings are changed so that they may let the person in. Until
    -- then it keeps an administrator who has no other way in from being counted as one who can
    -- sign in.
    refused       BOOLEAN     NOT NULL DEFAULT FALSE,
    -- When the provider last let the person in with nothing against their being an
    -- administrator, and whether no change of the settings since, of any provider, and no later
    -- try has put that in doubt. For whether an administrator may be turned away because there
    -- is this one: see SignInSSO in internal/store/sso.go.
    vouched_at    TIMESTAMPTZ,
    vouch_holds   BOOLEAN     NOT NULL DEFAULT FALSE,
    UNIQUE (provider_id, subject),
    -- One person per account. Without it, whoever is given a former employee's address
    -- would be let into the account that address used to belong to.
    UNIQUE (provider_id, user_id)
);
CREATE INDEX user_identities_user_idx ON user_identities (user_id);

CREATE TABLE auth_settings (
    tenant_id   BIGINT      PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    -- With this on, a password is accepted from break-glass accounts only.
    require_sso BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Where people reach this product: scheme, host and port. Stated and not taken from the
    -- request, because behind a load balancer the two differ, and because every node has to
    -- give a provider the same address.
    public_url  TEXT        NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  TEXT        NOT NULL DEFAULT ''
);

-- Failed sign-ins, counted here so that every server on this database counts the same ones.
--
-- What each scope is for, and the numbers, are in internal/store/signin.go. Every row runs out
-- by itself; housekeeping removes those that have.
CREATE TABLE sign_in_limits (
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- pair is one account from one address. The others are totals: of an account, of an
    -- address, of an address at the identity provider, and of everybody.
    scope         TEXT        NOT NULL,
    key           TEXT        NOT NULL,
    -- Of a pair, the tries so far. Of a total, a level that sinks with time.
    failures      DOUBLE PRECISION NOT NULL DEFAULT 0,
    -- How often a pair has been made to wait, and until when it is now.
    waits         INT         NOT NULL DEFAULT 0,
    blocked_until TIMESTAMPTZ,
    -- A total has reached its limit and has not sunk to half of it since.
    limited       BOOLEAN     NOT NULL DEFAULT FALSE,
    -- Tries since then that have no entry of their own in the audit log.
    unlogged      BIGINT      NOT NULL DEFAULT 0,
    counted_at    TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, scope, key),
    CONSTRAINT sign_in_limits_scope_chk CHECK (scope IN ('pair', 'account', 'address', 'sso', 'everyone'))
);
CREATE INDEX sign_in_limits_expiry_idx ON sign_in_limits (expires_at);
