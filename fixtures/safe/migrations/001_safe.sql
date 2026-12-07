-- Safe multi-tenant Supabase migration fixture
CREATE TABLE public.projects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    name text NOT NULL
);

ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY projects_owner_select
    ON public.projects
    FOR SELECT
    TO authenticated
    USING (user_id = auth.uid());

CREATE POLICY projects_owner_insert
    ON public.projects
    FOR INSERT
    TO authenticated
    WITH CHECK (user_id = auth.uid());

CREATE OR REPLACE FUNCTION public.get_project_count()
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF auth.uid() IS NULL THEN
        RAISE EXCEPTION 'Unauthorized';
    END IF;
    RETURN (SELECT count(*) FROM public.projects WHERE user_id = auth.uid());
END;
$$;
