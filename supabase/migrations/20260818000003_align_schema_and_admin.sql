-- ============================================================
-- Schema v2: aligns field/enum names with the real Lovable app
-- (reverse-engineered from its shipped JS bundle: latitude/longitude,
-- reporter_name/email/phone, other_poi_text, photo_url, admin_response,
-- admin_photo_url, and parking_condition/poi_tag key names) so a future
-- import from the real Supabase project maps 1:1.
--
-- Also adds: an operational status workflow beyond the original 5
-- states (in_progress / referred_to_team / installed / closed), and
-- admin management (promote/revoke/list admins by email).
--
-- Safe to re-run: drops the v1 objects first.
-- ============================================================

-- Dropping by name only (no parameter list) avoids signature-mismatch
-- errors if a previous partial run already changed the function's
-- signature. CASCADE on the rest makes this safe to re-run from any
-- partial state.
DROP FUNCTION IF EXISTS public.submit_bike_parking_report;
DROP FUNCTION IF EXISTS public.promote_to_admin;
DROP FUNCTION IF EXISTS public.revoke_admin;
DROP FUNCTION IF EXISTS public.list_admins;
DROP VIEW IF EXISTS public.submissions_public CASCADE;
DROP TABLE IF EXISTS public.submission_history CASCADE;
DROP TABLE IF EXISTS public.submissions CASCADE;
DROP TYPE IF EXISTS public.submission_status CASCADE;
DROP TYPE IF EXISTS public.parking_condition CASCADE;
DROP TYPE IF EXISTS public.poi_tag CASCADE;

-- ---------- roles / admin (kept from v1 if already present) ----------
DO $$ BEGIN
  CREATE TYPE public.app_role AS ENUM ('admin', 'moderator', 'user');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role public.app_role NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, role)
);
GRANT SELECT ON public.user_roles TO authenticated;
GRANT ALL ON public.user_roles TO service_role;
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.has_role(_user_id UUID, _role public.app_role)
RETURNS BOOLEAN LANGUAGE SQL STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT EXISTS (SELECT 1 FROM public.user_roles WHERE user_id = _user_id AND role = _role)
$$;
-- authenticated MUST be able to EXECUTE this: it's called from inside
-- RLS policy expressions (e.g. "Admins can view all submissions"),
-- which are evaluated under the querying role's own privileges.
-- SECURITY DEFINER only elevates privileges *inside* the function
-- body, not for the act of calling it — revoking EXECUTE here breaks
-- every RLS policy that references has_role() for `authenticated`.
REVOKE EXECUTE ON FUNCTION public.has_role(uuid, public.app_role) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.has_role(uuid, public.app_role) TO authenticated;

DROP POLICY IF EXISTS "Users can see own roles" ON public.user_roles;
CREATE POLICY "Users can see own roles" ON public.user_roles
  FOR SELECT TO authenticated USING (auth.uid() = user_id);

-- ---------- enums (keys match the real app) ----------
CREATE TYPE public.submission_status AS ENUM (
  'pending',           -- ממתין לאישור במערכת
  'in_review',         -- הבקשה התקבלה לבדיקה
  'approved',          -- הבקשה אושרה
  'in_progress',       -- בטיפול
  'referred_to_team',  -- הועבר לצוות
  'installed',         -- הותקן
  'rejected',          -- הבקשה נדחתה
  'closed',            -- נסגר
  'hidden'             -- מוסתר (מוסר ממפת הציבור)
);

CREATE TYPE public.parking_condition AS ENUM (
  'none',                 -- אין עמדות חניה לאופניים במיקום זה
  'nearby',                -- קיימות עמדות חניה לאופניים בקרבת מקום, אך לא בנקודה המדויקת
  'existing_needs_more'    -- קיימות עמדות חניה לאופניים במיקום זה, אך יש צורך בעמדות נוספות
);

CREATE TYPE public.poi_tag AS ENUM (
  'cultural', 'educational', 'health', 'commercial',
  'transport', 'park', 'residential', 'other'
);

-- ---------- case numbers ----------
CREATE SEQUENCE IF NOT EXISTS public.bp_case_number_seq START 1;

CREATE OR REPLACE FUNCTION public.generate_bp_case_number()
RETURNS TEXT LANGUAGE SQL VOLATILE SET search_path = public AS $$
  SELECT 'BP-' || to_char(now(), 'YYYY') || '-' || lpad(nextval('public.bp_case_number_seq')::text, 5, '0')
$$;

-- ---------- main table ----------
CREATE TABLE public.submissions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_number TEXT NOT NULL UNIQUE DEFAULT public.generate_bp_case_number(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  status public.submission_status NOT NULL DEFAULT 'pending',

  latitude DOUBLE PRECISION NOT NULL,
  longitude DOUBLE PRECISION NOT NULL,
  address TEXT,

  parking_condition public.parking_condition NOT NULL,
  existing_spaces_count INTEGER,
  points_of_interest public.poi_tag[] NOT NULL DEFAULT '{}',
  other_poi_text TEXT,
  comments TEXT,
  photo_url TEXT,

  -- Nullable: legacy imported rows may have no contact info.
  reporter_name TEXT,
  phone TEXT,
  email TEXT,

  -- Admin-only fields.
  admin_response TEXT,     -- shown publicly (e.g. "טופל, הותקנו 3 עמדות ב-X")
  admin_photo_url TEXT,    -- e.g. "after" photo once installed
  internal_notes TEXT      -- never shown publicly
);

GRANT SELECT, UPDATE ON public.submissions TO authenticated;
GRANT ALL ON public.submissions TO service_role;
ALTER TABLE public.submissions ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can view all submissions" ON public.submissions
  FOR SELECT TO authenticated USING (public.has_role(auth.uid(), 'admin'));
CREATE POLICY "Admins can update submissions" ON public.submissions
  FOR UPDATE TO authenticated USING (public.has_role(auth.uid(), 'admin'));

CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = public AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END; $$;
REVOKE EXECUTE ON FUNCTION public.update_updated_at_column() FROM PUBLIC, anon, authenticated;

CREATE TRIGGER trg_submissions_updated_at BEFORE UPDATE ON public.submissions
  FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

CREATE TABLE public.submission_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  submission_id UUID NOT NULL REFERENCES public.submissions(id) ON DELETE CASCADE,
  changed_by UUID REFERENCES auth.users(id),
  old_status public.submission_status,
  new_status public.submission_status,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON public.submission_history TO authenticated;
GRANT ALL ON public.submission_history TO service_role;
ALTER TABLE public.submission_history ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Admins can view history" ON public.submission_history
  FOR SELECT TO authenticated USING (public.has_role(auth.uid(), 'admin'));
CREATE POLICY "Admins can insert history" ON public.submission_history
  FOR INSERT TO authenticated WITH CHECK (public.has_role(auth.uid(), 'admin') AND changed_by = auth.uid());

CREATE OR REPLACE FUNCTION public.log_submission_status_change()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status THEN
    INSERT INTO public.submission_history (submission_id, changed_by, old_status, new_status)
    VALUES (NEW.id, auth.uid(), OLD.status, NEW.status);
  END IF;
  RETURN NEW;
END; $$;
REVOKE EXECUTE ON FUNCTION public.log_submission_status_change() FROM PUBLIC, anon, authenticated;

CREATE TRIGGER trg_submissions_status_change AFTER UPDATE ON public.submissions
  FOR EACH ROW EXECUTE FUNCTION public.log_submission_status_change();

-- ---------- public, PII-limited read (backs the public map) ----------
-- Matches the real app's own public projection: reporter_name IS shown,
-- but email/phone/existing_spaces_count/internal_notes are not.
-- Owned by the migration role, so it runs with elevated privileges for
-- RLS purposes even though anon has no direct SELECT grant on the table.
CREATE VIEW public.submissions_public AS
  SELECT id, case_number, created_at, status, latitude, longitude, address,
         parking_condition, points_of_interest, other_poi_text, comments,
         photo_url, reporter_name, admin_response, admin_photo_url
  FROM public.submissions
  WHERE status <> 'hidden';

GRANT SELECT ON public.submissions_public TO anon, authenticated;

-- ---------- validated public insert ----------
CREATE OR REPLACE FUNCTION public.submit_bike_parking_report(
  p_lat DOUBLE PRECISION,
  p_lng DOUBLE PRECISION,
  p_address TEXT,
  p_parking_condition public.parking_condition,
  p_reporter_name TEXT,
  p_reporter_phone TEXT,
  p_reporter_email TEXT,
  p_existing_spaces_count INTEGER DEFAULT NULL,
  p_points_of_interest public.poi_tag[] DEFAULT '{}',
  p_other_poi_text TEXT DEFAULT NULL,
  p_comments TEXT DEFAULT NULL,
  p_photo_url TEXT DEFAULT NULL
)
RETURNS TABLE (case_number TEXT, created_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_id UUID;
BEGIN
  IF p_lat IS NULL OR p_lat < -90 OR p_lat > 90 THEN
    RAISE EXCEPTION 'invalid lat';
  END IF;
  IF p_lng IS NULL OR p_lng < -180 OR p_lng > 180 THEN
    RAISE EXCEPTION 'invalid lng';
  END IF;
  IF p_parking_condition IS NULL THEN
    RAISE EXCEPTION 'invalid parking_condition';
  END IF;
  IF p_reporter_name IS NULL OR length(p_reporter_name) < 2 OR length(p_reporter_name) > 200 THEN
    RAISE EXCEPTION 'invalid reporter_name';
  END IF;
  IF p_reporter_email IS NULL OR p_reporter_email !~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' THEN
    RAISE EXCEPTION 'invalid reporter_email';
  END IF;
  IF p_reporter_phone IS NULL OR length(p_reporter_phone) < 6 OR length(p_reporter_phone) > 30 THEN
    RAISE EXCEPTION 'invalid reporter_phone';
  END IF;
  IF p_existing_spaces_count IS NOT NULL AND (p_existing_spaces_count < 0 OR p_existing_spaces_count > 1000) THEN
    RAISE EXCEPTION 'invalid existing_spaces_count';
  END IF;
  IF p_comments IS NOT NULL AND length(p_comments) > 5000 THEN
    RAISE EXCEPTION 'comments too long';
  END IF;
  IF p_address IS NOT NULL AND length(p_address) > 500 THEN
    RAISE EXCEPTION 'address too long';
  END IF;
  IF p_other_poi_text IS NOT NULL AND length(p_other_poi_text) > 500 THEN
    RAISE EXCEPTION 'other_poi_text too long';
  END IF;

  INSERT INTO public.submissions (
    latitude, longitude, address, parking_condition, existing_spaces_count,
    points_of_interest, other_poi_text, comments, photo_url,
    reporter_name, phone, email
  ) VALUES (
    p_lat, p_lng, p_address, p_parking_condition, p_existing_spaces_count,
    COALESCE(p_points_of_interest, '{}'), p_other_poi_text, p_comments, p_photo_url,
    p_reporter_name, p_reporter_phone, p_reporter_email
  )
  RETURNING id INTO v_id;

  RETURN QUERY
    SELECT s.case_number, s.created_at FROM public.submissions s WHERE s.id = v_id;
END;
$$;

GRANT EXECUTE ON FUNCTION public.submit_bike_parking_report(
  double precision, double precision, text, public.parking_condition,
  text, text, text, integer, public.poi_tag[], text, text, text
) TO anon, authenticated;

GRANT USAGE, SELECT ON SEQUENCE public.bp_case_number_seq TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.generate_bp_case_number() TO anon, authenticated;

-- ---------- admin-created submissions (phone-in / walk-in reports) ----------
-- Unlike submit_bike_parking_report, reporter contact info is optional
-- here and the admin picks the initial status directly. Gated by
-- has_role() inside the function body, which runs under the function
-- owner's privileges (unlike an RLS policy expression), so this does
-- NOT need EXECUTE granted broadly — only to authenticated, same as
-- promote_to_admin etc.
CREATE OR REPLACE FUNCTION public.admin_create_submission(
  p_lat DOUBLE PRECISION,
  p_lng DOUBLE PRECISION,
  p_address TEXT,
  p_parking_condition public.parking_condition,
  p_status public.submission_status DEFAULT 'pending',
  p_reporter_name TEXT DEFAULT NULL,
  p_reporter_phone TEXT DEFAULT NULL,
  p_reporter_email TEXT DEFAULT NULL,
  p_existing_spaces_count INTEGER DEFAULT NULL,
  p_points_of_interest public.poi_tag[] DEFAULT '{}',
  p_other_poi_text TEXT DEFAULT NULL,
  p_comments TEXT DEFAULT NULL,
  p_internal_notes TEXT DEFAULT NULL
)
RETURNS TABLE (id UUID, case_number TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_id UUID;
BEGIN
  IF NOT public.has_role(auth.uid(), 'admin') THEN
    RAISE EXCEPTION 'admins only';
  END IF;
  IF p_lat IS NULL OR p_lat < -90 OR p_lat > 90 THEN
    RAISE EXCEPTION 'invalid lat';
  END IF;
  IF p_lng IS NULL OR p_lng < -180 OR p_lng > 180 THEN
    RAISE EXCEPTION 'invalid lng';
  END IF;
  IF p_parking_condition IS NULL THEN
    RAISE EXCEPTION 'invalid parking_condition';
  END IF;

  INSERT INTO public.submissions (
    latitude, longitude, address, parking_condition, status,
    existing_spaces_count, points_of_interest, other_poi_text, comments,
    reporter_name, phone, email, internal_notes
  ) VALUES (
    p_lat, p_lng, p_address, p_parking_condition, p_status,
    p_existing_spaces_count, COALESCE(p_points_of_interest, '{}'), p_other_poi_text, p_comments,
    p_reporter_name, p_reporter_phone, p_reporter_email, p_internal_notes
  )
  RETURNING id INTO v_id;

  RETURN QUERY
    SELECT s.id, s.case_number FROM public.submissions s WHERE s.id = v_id;
END;
$$;

GRANT EXECUTE ON FUNCTION public.admin_create_submission(
  double precision, double precision, text, public.parking_condition, public.submission_status,
  text, text, text, integer, public.poi_tag[], text, text, text
) TO authenticated;

-- ---------- admin management ----------
-- Promote/revoke/list are all admin-gated inside the function body
-- (SECURITY DEFINER lets them read auth.users, which authenticated
-- users normally cannot).

CREATE OR REPLACE FUNCTION public.promote_to_admin(p_email TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID;
BEGIN
  IF NOT public.has_role(auth.uid(), 'admin') THEN
    RAISE EXCEPTION 'only admins can promote other users';
  END IF;
  SELECT id INTO v_uid FROM auth.users WHERE lower(email) = lower(p_email);
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'no registered user with that email — they must sign up in the admin login screen first';
  END IF;
  INSERT INTO public.user_roles (user_id, role) VALUES (v_uid, 'admin')
  ON CONFLICT (user_id, role) DO NOTHING;
END;
$$;
GRANT EXECUTE ON FUNCTION public.promote_to_admin(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.revoke_admin(p_email TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_uid UUID;
BEGIN
  IF NOT public.has_role(auth.uid(), 'admin') THEN
    RAISE EXCEPTION 'only admins can revoke other admins';
  END IF;
  SELECT id INTO v_uid FROM auth.users WHERE lower(email) = lower(p_email);
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'no such user';
  END IF;
  IF v_uid = auth.uid() THEN
    RAISE EXCEPTION 'cannot revoke your own admin access';
  END IF;
  DELETE FROM public.user_roles WHERE user_id = v_uid AND role = 'admin';
END;
$$;
GRANT EXECUTE ON FUNCTION public.revoke_admin(text) TO authenticated;

CREATE OR REPLACE FUNCTION public.list_admins()
RETURNS TABLE (user_id UUID, email TEXT, granted_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT public.has_role(auth.uid(), 'admin') THEN
    RAISE EXCEPTION 'admins only';
  END IF;
  RETURN QUERY
    SELECT ur.user_id, u.email::TEXT, ur.created_at
    FROM public.user_roles ur
    JOIN auth.users u ON u.id = ur.user_id
    WHERE ur.role = 'admin'
    ORDER BY ur.created_at;
END;
$$;
GRANT EXECUTE ON FUNCTION public.list_admins() TO authenticated;
