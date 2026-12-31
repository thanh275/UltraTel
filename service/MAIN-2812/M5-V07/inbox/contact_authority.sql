-- Install offline after the m2 contact schema and authority.sql.
-- EnrollmentWriter stages the encrypted book before projectFirst creates the
-- principal. A missing principal must invalidate the entire enrollment.
ALTER TABLE m2.contact_books ADD CONSTRAINT contact_book_principal
 FOREIGN KEY(environment,owner_id,generation)
 REFERENCES authority.principal(environment,account_id,generation)
 DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE m2.contact_permissions ADD CONSTRAINT contact_permission_device
 FOREIGN KEY(environment,owner_id,generation,device_id)
 REFERENCES authority.device(environment,account_id,generation,device_id);
ALTER TABLE m2.contact_subscriptions ADD CONSTRAINT contact_subscription_owner
 FOREIGN KEY(owner_id,generation) REFERENCES m2.contact_books(owner_id,generation);

-- Existing deployments must backfill and verify protected owner books for
-- any legacy subscriptions before adding the FK. Never infer consent.
-- Keep the canonical D1 tables and A1 index unchanged.
