-- ISOLATED LAB ONLY. This is not a live/startup migration.
CREATE TABLE public.futures_v2_trusted_mark_journal (
    contract text NOT NULL,
    issuer text NOT NULL,
    epoch text NOT NULL,
    reader_role name NOT NULL,
    active boolean NOT NULL DEFAULT false,
    last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    last_observed_at timestamptz,
    PRIMARY KEY (contract, issuer, epoch),
    CHECK ((last_sequence = 0) = (last_observed_at IS NULL))
);
CREATE UNIQUE INDEX futures_v2_trusted_mark_one_active
    ON public.futures_v2_trusted_mark_journal (contract) WHERE active;

-- Run as a dedicated non-runtime owner. Keep the PUBLIC role revoked and
-- grant only this signature to the explicitly assigned connector login.
CREATE FUNCTION public.consume_futures_v2_trusted_mark(
    p_contract text, p_issuer text, p_epoch text, p_sequence bigint,
    p_observed timestamptz, p_expires timestamptz
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    WITH admitted AS (
        UPDATE public.futures_v2_trusted_mark_journal
        SET last_sequence = p_sequence, last_observed_at = p_observed
        WHERE contract = p_contract AND issuer = p_issuer AND epoch = p_epoch
          AND reader_role = SESSION_USER AND active
          AND last_sequence < p_sequence
          AND (last_observed_at IS NULL OR last_observed_at <= p_observed)
          AND p_observed <= clock_timestamp() AND clock_timestamp() < p_expires
          AND p_expires > p_observed AND p_expires <= p_observed + INTERVAL '30 seconds'
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM admitted);
$$;
REVOKE ALL ON FUNCTION public.consume_futures_v2_trusted_mark(text,text,text,bigint,timestamptz,timestamptz) FROM PUBLIC;
