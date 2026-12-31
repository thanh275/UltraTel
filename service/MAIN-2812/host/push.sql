CREATE TABLE m2.push_delivery (
	environment text NOT NULL CHECK (environment ~ '^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'),
	ticket_digest bytea NOT NULL CHECK (octet_length(ticket_digest) = 32),
	event_digest bytea NOT NULL CHECK (octet_length(event_digest) = 32),
	purpose text NOT NULL CHECK (purpose IN ('alert', 'device')),
	revision bigint NOT NULL CHECK (revision >= 0 AND (revision > 0 OR purpose = 'device')),
	state text NOT NULL CHECK (state IN ('pending', 'sending', 'accepted', 'invalid', 'unknown', 'dropped')),
	staged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	PRIMARY KEY (environment, ticket_digest, event_digest)
);
