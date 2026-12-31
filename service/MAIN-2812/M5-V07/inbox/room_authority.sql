-- Offline indexes on the existing authority. Delivery and group invalidation
-- share the same room, reference leases and revocations, including on cutover.
CREATE INDEX room_live_leases ON authority.lease(environment,room_id,domain)
 WHERE revoked_at IS NULL;
CREATE INDEX room_live_references ON m2.reference_leases(room,purpose)
 WHERE NOT revoked;
CREATE INDEX room_active_grants ON m2.object_grants(room,room_version)
 WHERE NOT revoked;
CREATE INDEX room_grant_leases ON m2.object_leases(room,room_rev);
CREATE INDEX room_draft_cleanup ON m2.drafts(room,owner_id,generation)
 WHERE text_ref<>'';
