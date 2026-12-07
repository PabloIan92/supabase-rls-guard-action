-- Intentionally vulnerable migration fixture for CI dogfooding
CREATE TABLE public.invoices (
    id uuid PRIMARY KEY,
    customer_id uuid NOT NULL,
    amount_cents integer NOT NULL
);

CREATE TABLE public.notes (
    id uuid PRIMARY KEY,
    body text NOT NULL
);

ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_public_read
    ON public.notes
    FOR SELECT
    TO anon
    USING (true);

CREATE FUNCTION public.reset_demo_data()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    DELETE FROM public.notes;
END;
$$;
