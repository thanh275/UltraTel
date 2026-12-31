-- Install after EntryClaimDDL, PINAuthorityDDL, PINJournalDDL, registry,
-- D1 and M2. Owner-only offline migration, with no issuances or seed data.
CREATE TABLE authority.restart_intent (
 environment text NOT NULL,claim_id text NOT NULL,
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 phase text NOT NULL DEFAULT 'fresh' CHECK(phase IN ('fresh','dispatched','consumed')),
 dispatch_binding bytea CHECK(octet_length(dispatch_binding) BETWEEN 1 AND 131072),
 consumed_digest bytea CHECK(octet_length(consumed_digest)=32),
 PRIMARY KEY(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.spent_pin(environment,claim_id),
 CHECK((phase='fresh')=(dispatch_binding IS NULL)),
 CHECK((phase='consumed')=(consumed_digest IS NOT NULL))
);

CREATE TABLE authority.restart_terminal (
 environment text NOT NULL,claim_id text NOT NULL,
 state text NOT NULL CHECK(state IN ('stopped','committed')),
 receipt_ref text CHECK(receipt_ref ~ '^[0-9a-f]{48}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 131072),
 PRIMARY KEY(environment,claim_id),UNIQUE(environment,receipt_ref),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.restart_intent,
 CHECK((state='committed')=(receipt_ref IS NOT NULL))
);

-- The replication-safe independent ledger allocates its own offset.
-- These rows are transaction witnesses and never substitute for its fence.
CREATE TABLE authority.restart_fence (
 environment text NOT NULL,claim_id text NOT NULL,
 account_id text NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 ledger_offset bigint NOT NULL CHECK(ledger_offset>0),
 cutover bigint NOT NULL CHECK(cutover BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(environment,account_id,generation),
 UNIQUE(environment,ledger_offset),UNIQUE(environment,claim_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.restart_intent,
 FOREIGN KEY(environment,account_id,generation) REFERENCES authority.principal
);

CREATE TABLE authority.restart_effect (
 environment text NOT NULL,claim_id text NOT NULL,domain text NOT NULL,
 event_id text NOT NULL CHECK(event_id ~ '^[0-9a-f]{48}$'),
 through bigint NOT NULL CHECK(through>0),
 PRIMARY KEY(environment,claim_id,domain),UNIQUE(environment,event_id),
 FOREIGN KEY(environment,claim_id) REFERENCES authority.restart_fence(environment,claim_id)
);
REVOKE ALL ON TABLE authority.restart_intent,authority.restart_terminal,
 authority.restart_fence,authority.restart_effect FROM PUBLIC;
