"""Comprehensive unittest suite for Supabase RLS Guard GitHub Action."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src import audit  # noqa: E402


def write_file(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class TestSupabaseRlsGuard(unittest.TestCase):
    def test_rls_001_missing_and_enabled_across_migrations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001_init.sql",
                "CREATE TABLE public.notes (id int);\nCREATE TABLE public.tasks (id int);\n",
            )
            write_file(
                root,
                "migrations/002_enable.sql",
                "ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;\n",
            )
            res = audit.audit_directory(root)
            findings = res["findings"]
            self.assertEqual(
                [(f["rule_id"], f["file"], f["line"]) for f in findings],
                [("RLS-001", "migrations/001_init.sql", 2)],
            )
            self.assertIn("ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;", findings[0]["fix"])
            self.assertEqual(res["score"], 75)

    def test_rls_002_unrestricted_vs_scoped_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001.sql",
                """
CREATE TABLE public.notes (id int, user_id uuid);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY open_read ON public.notes FOR SELECT TO anon USING (true);
CREATE POLICY open_write ON public.notes FOR INSERT WITH CHECK (true);
CREATE POLICY own_read ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
""",
            )
            res = audit.audit_directory(root)
            rls_002 = [f for f in res["findings"] if f["rule_id"] == "RLS-002"]
            self.assertEqual(len(rls_002), 2)
            self.assertTrue(all("TO authenticated" in f["fix"] and "auth.uid()" in f["fix"] for f in rls_002))
            self.assertEqual(res["score"], 70)

    def test_rpc_001_security_definer_requires_search_path_and_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001.sql",
                """
CREATE FUNCTION public.unsafe_no_guard() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM 1; END;
$$;
CREATE FUNCTION public.unsafe_no_path() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
CREATE FUNCTION public.safe_definer() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
""",
            )
            res = audit.audit_directory(root)
            rpc_001 = [f for f in res["findings"] if f["rule_id"] == "RPC-001"]
            self.assertEqual(len(rpc_001), 2)
            self.assertEqual([f["line"] for f in rpc_001], [2, 5])
            self.assertIn("search_path", rpc_001[0]["fix"])

    def test_rpc_002_chronological_create_drop_recreate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001_create.sql",
                "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\n"
                "CREATE FUNCTION public.gone() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\n",
            )
            write_file(
                root,
                "migrations/002_drop.sql",
                "DROP FUNCTION public.live();\nDROP FUNCTION public.gone();\n",
            )
            write_file(
                root,
                "migrations/003_recreate.sql",
                "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\n",
            )
            write_file(
                root,
                "src/api.ts",
                "db.rpc('live')\ndb.rpc('gone')\ndb.rpc('never_created')\n",
            )
            res = audit.audit_directory(root)
            rpc_002 = [f for f in res["findings"] if f["rule_id"] == "RPC-002"]
            self.assertEqual([(f["line"], "gone" in f["fix"], "never_created" in f["fix"]) for f in rpc_002], [
                (2, True, False),
                (3, False, True),
            ])

    def test_sec_001_redacts_secrets_and_allows_env_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            synthetic_jwt = "eyJhbGciOi" + "JIUzI1NiJ9.syntheticPayload.syntheticSig"
            write_file(
                root,
                "src/client.ts",
                f"const SUPABASE_SERVICE_ROLE_KEY = 'real-secret-value';\n"
                f"const role = 'service_role';\n"
                f"const token = '{synthetic_jwt}';\n",
            )
            write_file(
                root,
                ".env.example",
                "VITE_API_SECRET=<your-secret>\n"
                "VITE_OTHER_SECRET=placeholder_value\n"
                "VITE_SERVICE_ROLE_KEY=actual-leaked-key\n",
            )
            res = audit.audit_directory(root)
            sec_001 = [f for f in res["findings"] if f["rule_id"] == "SEC-001"]
            self.assertEqual(len(sec_001), 4)
            json_report = audit.render_json(res)
            self.assertNotIn("real-secret-value", json_report)
            self.assertNotIn("eyJhbGciOi", json_report)
            self.assertNotIn("actual-leaked-key", json_report)
            self.assertIn("<redacted JWT>", json_report)
            self.assertIn("<redacted>", json_report)

    def test_clean_safe_fixture_and_skipped_directories(self) -> None:
        res = audit.audit_directory(REPO_ROOT / "fixtures" / "safe")
        self.assertEqual(res["summary"]["total"], 0)
        self.assertEqual(res["summary"]["critical"], 0)
        self.assertEqual(res["score"], 100)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001.sql",
                "CREATE TABLE public.ok (id int);\nALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;\n",
            )
            write_file(root, "node_modules/bad.sql", "CREATE TABLE public.bad (id int);")
            write_file(root, "dist/src/bad.ts", "const k = 'service_role';")
            self.assertEqual(audit.audit_directory(root)["summary"]["total"], 0)

    def test_vulnerable_fixture_catches_all_five_rules(self) -> None:
        res = audit.audit_directory(REPO_ROOT / "fixtures" / "vulnerable")
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(rule_ids, {"RLS-001", "RLS-002", "RPC-001", "RPC-002", "SEC-001"})
        self.assertGreaterEqual(res["summary"]["critical"], 2)
        self.assertLess(res["score"], 50)

    def test_sarif_2_1_0_schema_validity(self) -> None:
        res = audit.audit_directory(REPO_ROOT / "fixtures" / "vulnerable")
        sarif = json.loads(audit.render_sarif(res))

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "Supabase RLS Guard")
        self.assertEqual(len(driver["rules"]), 5)
        rule_map = {r["id"]: r for r in driver["rules"]}
        self.assertEqual(set(rule_map.keys()), {"RLS-001", "RLS-002", "RPC-001", "RPC-002", "SEC-001"})

        self.assertEqual(len(run["results"]), res["summary"]["total"])
        for item in run["results"]:
            self.assertIn(item["ruleId"], rule_map)
            self.assertIn(item["level"], {"error", "warning"})
            loc = item["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)

    def test_cli_exit_codes_and_github_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001.sql",
                "CREATE TABLE public.notes (id int);\n"
                "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n"
                "CREATE POLICY open_p ON public.notes FOR SELECT TO anon USING (true);\n",
            )
            sarif_file = root / "out.sarif"
            gh_out = root / "github_output.txt"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code_critical = audit.main([str(root), "--fail-on", "critical", "--sarif-file", str(sarif_file)])
            self.assertEqual(code_critical, 0)
            self.assertTrue(sarif_file.is_file())

            buf = io.StringIO()
            with redirect_stdout(buf):
                code_high = audit.main(
                    [
                        str(root),
                        "--fail-on",
                        "high",
                        "--sarif-file",
                        str(sarif_file),
                        "--github-output",
                        str(gh_out),
                    ]
                )
            self.assertEqual(code_high, 1)
            gh_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("score=85", gh_text)
            self.assertIn("findings-count=1", gh_text)
            self.assertIn("critical-count=0", gh_text)
            self.assertIn(f"sarif-path={sarif_file}", gh_text)

            buf = io.StringIO()
            with redirect_stdout(buf):
                code_none = audit.main([str(root), "--fail-on", "none"])
            self.assertEqual(code_none, 0)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                code_bad = audit.main([str(root / "does-not-exist")])
            self.assertEqual(code_bad, 2)

    def test_markdown_pr_comment_and_utm_links(self) -> None:
        res = audit.audit_directory(REPO_ROOT / "fixtures" / "vulnerable")
        md = audit.render_markdown(res, fail_on="critical")
        self.assertIn(audit.PR_COMMENT_MARKER, md)
        self.assertIn("FAIL", md)
        self.assertIn("https://pablian.gumroad.com/l/dtczmd", md)
        self.assertIn("https://apify.com/pabloian92/mcp-supabase-rls-auditor", md)
        self.assertIn("utm_source=github-action", md)

    def test_pro_license_graceful_skip_and_mocked_pro_features(self) -> None:
        # Empty key skips network completely
        with mock.patch("urllib.request.urlopen") as mocked_open:
            status = audit.verify_pro_license("")
            self.assertFalse(status["active"])
            self.assertEqual(status["reason"], "no_key")
            mocked_open.assert_not_called()

        # Valid mocked Gumroad license activates Pro
        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = json.dumps(
            {"success": True, "purchase": {"refunded": False, "chargebacked": False}}
        ).encode("utf-8")
        fake_resp.__enter__.return_value = fake_resp
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            status = audit.verify_pro_license("DEMO-PRO-KEY-1234")
            self.assertTrue(status["active"])
            self.assertEqual(status["mode"], "pro")

        # Pro unlocks SQL remediation patch + ignore config + inline ignore
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_file(
                root,
                "migrations/001.sql",
                "-- rls-guard-ignore: RLS-001\n"
                "CREATE TABLE public.ignored_table (id int);\n"
                "CREATE TABLE public.exposed_table (id int);\n",
            )
            write_file(
                root,
                ".rlsguardignore.json",
                json.dumps({"ignore_rules": ["RPC-002"], "ignore_paths": []}),
            )
            write_file(root, "src/app.ts", "db.rpc('missing_fn');\n")

            free_res = audit.audit_directory(root, pro_active=False)
            self.assertEqual(free_res["summary"]["total"], 3)
            self.assertNotIn("remediation_sql", free_res)

            pro_res = audit.audit_directory(root, pro_active=True)
            self.assertEqual(pro_res["summary"]["total"], 1)
            self.assertEqual(pro_res["summary"]["suppressed"], 2)
            self.assertIn("ALTER TABLE public.exposed_table ENABLE ROW LEVEL SECURITY;", pro_res["remediation_sql"])

    def test_pro_license_network_error_falls_back_gracefully(self) -> None:
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            status = audit.verify_pro_license("SOME-KEY-999")
            self.assertFalse(status["active"])
            self.assertEqual(status["mode"], "free")
            self.assertEqual(status["reason"], "verification_unavailable")


if __name__ == "__main__":
    unittest.main()
