-- Disposable test-only authority/inbox/cursor. Never apply to a deployment.
CREATE ROLE bitdx_fixture_outbox_delivery LOGIN;
CREATE SCHEMA matcher_pub_fixture;
CREATE TABLE matcher_pub_fixture.grant_head (
 symbol text PRIMARY KEY,
 release_ref text NOT NULL,
 release_epoch bigint NOT NULL,
 publisher text NOT NULL,
 approval_id text NOT NULL,
 generation bigint NOT NULL,
 sequence bigint NOT NULL,
 snapshot_sha text NOT NULL,
 token_sha text NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE TABLE matcher_pub_fixture.receiver_inbox (
 symbol text NOT NULL,
 release_ref text NOT NULL,
 release_epoch bigint NOT NULL,
 effect text NOT NULL,
 trade text NOT NULL,
 digest text NOT NULL,
 reference jsonb NOT NULL,
 PRIMARY KEY (symbol,release_ref,release_epoch,effect),
 UNIQUE (symbol,release_ref,release_epoch,trade)
);
CREATE TABLE matcher_pub_fixture.cursor (
 symbol text NOT NULL,
 release_ref text NOT NULL,
 release_epoch bigint NOT NULL,
 head jsonb NOT NULL,
 PRIMARY KEY (symbol,release_ref,release_epoch)
);
CREATE FUNCTION matcher_pub_fixture.lock_grant(
 target text, rel text, ep bigint, worker text, approval text, generation bigint,
 sequence bigint, sha text, secret text
) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT EXISTS (SELECT 1 FROM matcher_pub_fixture.grant_head g
   WHERE g.symbol=target AND g.release_ref=rel AND g.release_epoch=ep AND g.publisher=worker
   AND g.approval_id=approval AND g.generation=$6 AND g.sequence=$7
   AND g.snapshot_sha=sha AND g.token_sha=secret AND g.expires_at>clock_timestamp() FOR UPDATE)
$$;
-- Independently bind delivered references to the underlying canonical outbox,
-- not just to an in-memory matcher trade or an asserted receipt ID.
CREATE VIEW matcher_pub_fixture.canonical_references AS
 SELECT release_ref,release_epoch,symbol,effect_id,trade_id,candidate_digest,command_digest,'opening'::text AS kind
 FROM bitdx_v2_authority.ordinary_opening_fill_outbox_v1
 UNION ALL
 SELECT release_ref,release_epoch,symbol,effect_id,trade_id,candidate_digest,command_digest,'closing'::text AS kind
 FROM bitdx_v2_authority.ordinary_paired_close_outbox_v1;
REVOKE ALL ON FUNCTION matcher_pub_fixture.lock_grant(text,text,bigint,text,text,bigint,bigint,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA matcher_pub_fixture TO bitdx_fixture_outbox_delivery;
GRANT EXECUTE ON FUNCTION matcher_pub_fixture.lock_grant(text,text,bigint,text,text,bigint,bigint,text,text) TO bitdx_fixture_outbox_delivery;
GRANT SELECT ON matcher_pub_fixture.canonical_references TO bitdx_fixture_outbox_delivery;
GRANT SELECT,INSERT ON matcher_pub_fixture.receiver_inbox TO bitdx_fixture_outbox_delivery;
GRANT SELECT,INSERT,UPDATE ON matcher_pub_fixture.cursor TO bitdx_fixture_outbox_delivery;
CREATE FUNCTION matcher_pub_fixture.data_root() RETURNS text
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT current_setting('data_directory')
$$;
REVOKE ALL ON FUNCTION matcher_pub_fixture.data_root() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION matcher_pub_fixture.data_root() TO bitdx_fixture_outbox_delivery;
