-- Count only; no IDs, order payloads, positions, or accounts leave PostgreSQL.
-- NULL symbols are deliberately collected in one unattributed bucket.
WITH catalog(symbol) AS (SELECT unnest($1::text[])),
orders_seen AS (
 SELECT CASE WHEN e.market='FUTURES' AND e.symbol=ANY($1) AND e.ver>0
                  AND e.order_json->>'market'=e.market AND e.order_json->>'symbol'=e.symbol
                  AND e.order_json->>'id'=e.order_id
                  AND e.order_json->>'status' IN ('OPEN','PARTIALLY_FILLED','PENDING')
                  AND e.order_json->>'type' IN ('LIMIT','MARKET','STOP','IOC','FOK','POST_ONLY')
             THEN e.symbol END AS symbol,
        CASE WHEN COALESCE(e.order_json->>'type','')='STOP'
                  OR COALESCE(e.order_json->>'stopPrice','0') NOT IN ('','0','0.0')
                  OR COALESCE(jsonb_typeof(e.order_json->'protectionPlan'),'null') NOT IN ('null')
             THEN true ELSE false END AS conditional
   FROM public.engine_state_orders e
  WHERE e.open
    AND NOT (COALESCE(e.market,'') IN ('SPOT','OPTIONS','COMBO_OPTIONS') AND
             COALESCE(e.order_json->>'market','')=e.market AND
             COALESCE(e.order_json->>'symbol','')=e.symbol AND
             COALESCE(e.order_json->>'id','')=e.order_id)
), positions_seen AS (
 SELECT CASE WHEN e.ver>0 AND e.pos_json->>'Symbol'=ANY($1)
                  AND (e.pos_json->'liquidationPending' IS NULL OR
                       jsonb_typeof(e.pos_json->'liquidationPending')='boolean')
             THEN e.pos_json->>'Symbol' END AS symbol,
        CASE WHEN e.pos_json->>'liquidationPending'='true'
                   OR (e.pos_json->'liquidationPending' IS NOT NULL AND
                       jsonb_typeof(e.pos_json->'liquidationPending')<>'boolean')
             THEN true ELSE false END AS pending
   FROM public.engine_state_positions e WHERE NOT e.closed
), journal_arrays AS (
 SELECT j.payload::jsonb->'trade_ids' AS ids, j.state
   FROM public.settlement_journal j WHERE j.state <> 'aborted'
), missing_ids AS (
 SELECT DISTINCT t.id #>> '{}' AS id
   FROM journal_arrays j
   CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(j.ids)='array' THEN j.ids ELSE '[]'::jsonb END) t(id)
  WHERE jsonb_typeof(t.id)='string' AND COALESCE(t.id #>> '{}','')<>'' AND
        NOT EXISTS (SELECT FROM public.engine_state_fills f WHERE f.trade_id=t.id #>> '{}')
), missing_or_unknown AS (
 -- Actual settlement-journal payloads contain no authoritative per-trade
 -- Futures symbol if analytics has not yet linked the persisted trade.
 -- Leave all missing fill IDs unattributed: never trust an analytics join.
 SELECT count(*)::bigint n FROM missing_ids
 UNION ALL
 SELECT count(*)::bigint FROM journal_arrays j
  WHERE COALESCE(jsonb_typeof(j.ids),'')<>'array'
     OR CASE WHEN jsonb_typeof(j.ids)='array'
             THEN jsonb_array_length(j.ids)=0
                  OR EXISTS(SELECT FROM jsonb_array_elements(j.ids) x(z)
                             WHERE jsonb_typeof(x.z)<>'string' OR COALESCE(x.z #>> '{}','')='')
             ELSE false END
), pending_journal AS (
 SELECT count(*)::bigint n FROM journal_arrays WHERE state IN ('pending','blocked')
), pending_client AS (
 -- The reservation table's key does not include market/contract, and the
 -- still-pending reservation frequently has no order JSON or order ID.
 SELECT count(*)::bigint n FROM public.client_order_reservations WHERE state<>'done'
), merged AS (
 SELECT symbol, count(*) FILTER (WHERE NOT conditional) working, count(*) FILTER (WHERE conditional) conditional,
        0::bigint positions, 0::bigint liquidating, 0::bigint missing, 0::bigint pending,0::bigint unresolved_journal
   FROM orders_seen GROUP BY symbol
 UNION ALL SELECT symbol,0,0,count(*),count(*) FILTER (WHERE pending),0,0,0
   FROM positions_seen GROUP BY symbol
 UNION ALL SELECT NULL,0,0,0,0,n,0,0 FROM missing_or_unknown
 UNION ALL SELECT NULL,0,0,0,0,0,n,0 FROM pending_client
 UNION ALL SELECT NULL,0,0,0,0,0,0,n FROM pending_journal
), requested AS (
 SELECT symbol, true named FROM catalog
 UNION ALL SELECT NULL, false
)
SELECT COALESCE(r.symbol,''),
       COALESCE(sum(m.working),0)::bigint, COALESCE(sum(m.conditional),0)::bigint,
       COALESCE(sum(m.positions),0)::bigint, COALESCE(sum(m.liquidating),0)::bigint,
       COALESCE(sum(m.missing),0)::bigint, COALESCE(sum(m.pending),0)::bigint,
       COALESCE(sum(m.unresolved_journal),0)::bigint
  FROM requested r
  LEFT JOIN merged m ON m.symbol IS NOT DISTINCT FROM r.symbol
 GROUP BY r.named, r.symbol
 ORDER BY r.named DESC, r.symbol COLLATE "C"
