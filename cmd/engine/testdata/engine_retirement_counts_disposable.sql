-- Disposable fixture only: no customer data, positions or identities.
CREATE ROLE bitdx_v1_engine_retirement_reader LOGIN;
CREATE TABLE engine_state_meta(
 id smallint PRIMARY KEY CHECK(id=1), tracking_since timestamptz NOT NULL,
 generation bigint NOT NULL, last_flush_at timestamptz
);
CREATE TABLE engine_state_orders (
 order_id text PRIMARY KEY, symbol text NOT NULL, market text NOT NULL,
 account_id text NOT NULL, open boolean NOT NULL, order_json jsonb, ver bigint NOT NULL
);
CREATE TABLE engine_state_positions (pos_key text PRIMARY KEY, closed boolean NOT NULL, pos_json jsonb, ver bigint NOT NULL);
CREATE TABLE engine_state_fills (trade_id text PRIMARY KEY, recorded_at timestamptz NOT NULL DEFAULT NOW());
CREATE TABLE client_order_reservations (
 account_id text NOT NULL, client_order_id text NOT NULL, fingerprint text NOT NULL,
 state text NOT NULL CHECK(state IN('pending','done')), order_id text, http_status integer, error_text text,
 order_json text, response_body text, created_at timestamptz NOT NULL DEFAULT NOW(), updated_at timestamptz NOT NULL DEFAULT NOW(),
 PRIMARY KEY(account_id,client_order_id)
);
CREATE TABLE settlement_journal (
 effect_id text PRIMARY KEY, account_ids text[] NOT NULL, fingerprint text NOT NULL, payload text NOT NULL,
 state text NOT NULL CHECK(state IN('pending','applied','blocked','aborted')), detail text,
 created_at timestamptz NOT NULL DEFAULT NOW(), updated_at timestamptz NOT NULL DEFAULT NOW()
);
INSERT INTO engine_state_meta VALUES (1,to_timestamp(1750000000),41,to_timestamp(1750001000));
INSERT INTO engine_state_orders VALUES
 ('fixture-private-order-a','BTC-BI2XUSD','FUTURES','fixture-private-user',true,
  '{"id":"fixture-private-order-a","symbol":"BTC-BI2XUSD","market":"FUTURES","type":"LIMIT","status":"OPEN"}',1),
 ('fixture-private-order-b','BI2X-BI2XUSD','FUTURES','fixture-private-user',true,
  '{"id":"fixture-private-order-b","symbol":"BI2X-BI2XUSD","market":"FUTURES","type":"STOP","status":"PENDING","stopPrice":"8"}',2),
 ('fixture-private-order-spot','BI2X-BI2XUSD','SPOT','fixture-private-user',true,
  '{"id":"fixture-private-order-spot","symbol":"BI2X-BI2XUSD","market":"SPOT","type":"LIMIT","status":"OPEN"}',3),
 ('fixture-private-order-conflict','ETH-BI2XUSD','SPOT','fixture-private-user',true,
  '{"id":"fixture-private-order-conflict","symbol":"ETH-BI2XUSD","market":"FUTURES","type":"LIMIT","status":"OPEN"}',4),
 ('fixture-private-order-closed','SOL-BI2XUSD','FUTURES','fixture-private-user',false,NULL,5);
INSERT INTO engine_state_positions VALUES
 ('fixture-private-user:BI2X-BI2XUSD',false,'{"AccountID":"fixture-private-user","Symbol":"BI2X-BI2XUSD","Size":"3","liquidationPending":true}',1),
 ('fixture-private-user:missing',false,'{"AccountID":"fixture-private-user","Size":"1"}',2),
 ('fixture-private-user:BTC-BI2XUSD',true,NULL,3);
INSERT INTO engine_state_fills(trade_id) VALUES ('fixture-private-fill-complete');
INSERT INTO settlement_journal(effect_id,account_ids,fingerprint,payload,state) VALUES
 ('effect-a',ARRAY['fixture-private-user'],'fingerprint-a','{"trade_ids":["fixture-private-fill-complete","fixture-private-fill-a"]}','applied'),
 ('effect-b',ARRAY['fixture-private-user'],'fingerprint-b','{"trade_ids":["fixture-private-fill-b"]}','pending'),
 ('effect-c',ARRAY['fixture-private-user'],'fingerprint-c','{"trade_ids":[0]}','applied'),
 ('effect-d',ARRAY['fixture-private-user'],'fingerprint-d','{"trade_ids":["excluded-aborted"]}','aborted');
INSERT INTO client_order_reservations(account_id,client_order_id,fingerprint,state) VALUES
 ('fixture-private-user','client-pending','fingerprint-pending','pending'),
 ('fixture-private-user','client-done','fingerprint-done','done');
GRANT USAGE ON SCHEMA public TO bitdx_v1_engine_retirement_reader;
GRANT SELECT ON engine_state_meta,engine_state_orders,engine_state_positions,engine_state_fills,client_order_reservations,settlement_journal
 TO bitdx_v1_engine_retirement_reader;
