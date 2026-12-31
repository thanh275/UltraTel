-- Offline after ReferenceLeaseDDL, M2JournalDDL and authority.room.
-- Exactly one copy delivery can consume a dedicated copy_message lease.
CREATE TABLE authority.copy_delivery (
 ref text PRIMARY KEY REFERENCES m2.reference_leases(ref),
 environment text NOT NULL, binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 1 AND 4194336),
 event_id text UNIQUE REFERENCES m2.operations(event_id) DEFERRABLE INITIALLY DEFERRED,
 message_id text, seq bigint CHECK(seq BETWEEN 1 AND 9007199254740991),
 UNIQUE(environment,binding),
 CHECK((event_id IS NULL)=(message_id IS NULL) AND (event_id IS NULL)=(seq IS NULL))
);
REVOKE ALL ON authority.copy_delivery FROM PUBLIC;
