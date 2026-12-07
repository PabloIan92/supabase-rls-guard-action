#!/usr/bin/env python3
"""Zero-dependency Supabase RLS, RPC, and client-secret static auditor.

Uses only the Python 3 standard library so it runs in sub-second CI steps
without pip install, network calls (in Free mode), or database credentials.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "Supabase RLS Guard"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://github.com/PabloIan92/supabase-rls-guard-action"
GUMROAD_PRODUCT_PERMALINK = "dtczmd"
GUMROAD_VERIFY_URL = "https://api.gumroad.com/v2/licenses/verify"
GUMROAD_PRO_URL = (
    "https://pablian.gumroad.com/l/dtczmd"
    "?utm_source=github-action&utm_medium=pr-comment&utm_campaign=supabase-rls-guard"
)
APIFY_MCP_URL = (
    "https://apify.com/pabloian92/mcp-supabase-rls-auditor"
    "?utm_source=github-action&utm_medium=pr-comment&utm_campaign=supabase-rls-guard"
)
PR_COMMENT_MARKER = "<!-- supabase-rls-guard-action -->"

SKIP_DIRS = {
    "node_modules",
    ".git",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
}
CLIENT_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx"}

IDENT = r'(?:(?:"[^"]+"|[A-Za-z_][\w$]*)\.)?(?:"[^"]+"|[A-Za-z_][\w$]*)'
TABLE_CREATE = re.compile(
    r'\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(public\.(?:"[^"]+"|[\w]+))(?=\s|\()',
    re.I,
)
TABLE_ENABLE = re.compile(
    r'\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(public\.(?:"[^"]+"|[\w]+))\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b',
    re.I,
)
POLICY_CREATE = re.compile(
    r'\bCREATE\s+POLICY\s+("[^"]+"|[\w]+)\s+ON\s+(' + IDENT + r')\b',
    re.I,
)
TRUE_CLAUSE = re.compile(r'\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)', re.I)
FUNCTION_CREATE = re.compile(
    r'\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(' + IDENT + r')\s*\(',
    re.I,
)
FUNCTION_DROP = re.compile(
    r'\bDROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?(' + IDENT + r')(?=\s|\(|;|$)',
    re.I,
)
RPC_CALL = re.compile(r'\.rpc\s*\(\s*[\'"]([A-Za-z_][\w$]*)[\'"]', re.I)
SECRET_NAME = re.compile(
    r'\b(?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\b',
    re.I,
)
JWT = re.compile(r'eyJhbGciOi[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+){1,2}')
SERVICE_ROLE = re.compile(r'\bservice_role\b', re.I)
PLACEHOLDER = re.compile(
    r'^(?:[<\{\[]|(?:your|example|sample|placeholder|changeme|xxx|replace|dummy)(?:\b|_))',
    re.I,
)
INLINE_IGNORE = re.compile(
    r'(?:--|//)\s*rls-guard-ignore\s*:\s*([A-Z0-9,\s_-]+)',
    re.I,
)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    title: str
    description: str
    fix: str
    sarif_level: str
    security_severity: str


RULES: dict[str, Rule] = {
    "RLS-001": Rule(
        rule_id="RLS-001",
        severity="CRITICAL",
        title="Public table has RLS disabled",
        description=(
            "A table in the public schema is created without an accompanying "
            "ALTER TABLE ... ENABLE ROW LEVEL SECURITY statement, exposing all "
            "rows to the Supabase PostgREST API."
        ),
        fix="ALTER TABLE public.{name} ENABLE ROW LEVEL SECURITY;",
        sarif_level="error",
        security_severity="9.1",
    ),
    "RLS-002": Rule(
        rule_id="RLS-002",
        severity="HIGH",
        title="Policy grants unrestricted access",
        description=(
            "An RLS policy uses USING (true) or WITH CHECK (true) without "
            "scoping to authenticated users or while exposing access to anon/public."
        ),
        fix=(
            "Replace the policy with a scoped role and row predicate, for example: "
            "CREATE POLICY {name} ON {table} FOR SELECT TO authenticated "
            "USING (user_id = auth.uid()); For writes, use WITH CHECK (user_id = auth.uid())."
        ),
        sarif_level="warning",
        security_severity="7.8",
    ),
    "RPC-001": Rule(
        rule_id="RPC-001",
        severity="HIGH",
        title="SECURITY DEFINER function lacks a search path or authorization guard",
        description=(
            "A PostgreSQL SECURITY DEFINER function runs with creator privileges "
            "and must lock down SET search_path as well as verify caller identity "
            "(such as auth.uid() or request.jwt claims)."
        ),
        fix=(
            "In the function definition, add SET search_path = public, pg_temp and reject "
            "unauthorized callers, for example: IF auth.uid() IS NULL THEN "
            "RAISE EXCEPTION 'Unauthorized'; END IF; Restrict EXECUTE to intended roles."
        ),
        sarif_level="warning",
        security_severity="8.0",
    ),
    "RPC-002": Rule(
        rule_id="RPC-002",
        severity="HIGH",
        title="Frontend calls a missing RPC function",
        description=(
            "Client code calls .rpc('<name>') for a PostgreSQL function that is not "
            "defined in the latest chronological SQL migration state."
        ),
        fix=(
            "Create or recreate public.{name} in a later migration, or change the "
            "frontend .rpc('{name}', ...) call to an existing function name."
        ),
        sarif_level="warning",
        security_severity="6.5",
    ),
    "SEC-001": Rule(
        rule_id="SEC-001",
        severity="CRITICAL",
        title="Potential secret exposed in client material",
        description=(
            "Client-side code or .env.example contains a Supabase service_role key "
            "reference, sensitive VITE_* secret, or hardcoded JWT token."
        ),
        fix=(
            "Remove the credential from client code and .env.example. Keep the service "
            "role key in a server-only environment variable, never a VITE_ variable. "
            "Rotate any credential that was committed."
        ),
        sarif_level="error",
        security_severity="9.5",
    ),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str
    resource: str = ""

    def as_dict(self) -> dict[str, str | int]:
        data: dict[str, str | int] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "fix": self.fix,
        }
        if self.resource:
            data["resource"] = self.resource
        return data


def _name(value: str) -> str:
    return value.replace('"', "").lower()


def _base_name(value: str) -> str:
    return _name(value).rsplit(".", 1)[-1]


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(text: str, offset: int) -> str:
    lines = text.splitlines()
    idx = _line(text, offset) - 1
    line = lines[idx].strip() if 0 <= idx < len(lines) else ""
    line = JWT.sub("<redacted JWT>", line)
    line = re.sub(
        r'((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\s*[:=]\s*)([^\s,;]+)',
        r'\1<redacted>',
        line,
        flags=re.I,
    )
    return line[:240]


def _finding(
    rule_id: str,
    path: Path,
    root: Path,
    text: str,
    offset: int,
    resource: str = "",
    **fix_fields: str,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=rule.severity,
        title=rule.title,
        file=path.relative_to(root).as_posix(),
        line=_line(text, offset),
        snippet=_snippet(text, offset),
        fix=rule.fix.format(**fix_fields),
        resource=resource,
    )


def _sql_statements(text: str) -> list[tuple[int, str]]:
    """Split at SQL semicolons outside comments, quotes, and dollar bodies.

    Comments are replaced with spaces so offsets and line numbers remain stable.
    """
    chars = list(text)
    starts = [0]
    i = 0
    state = "normal"
    tag = ""
    while i < len(text):
        pair = text[i : i + 2]
        if state == "line":
            if text[i] == "\n":
                state = "normal"
            else:
                chars[i] = " "
        elif state == "block":
            if pair == "*/":
                chars[i : i + 2] = "  "
                i += 2
                state = "normal"
                continue
            if text[i] != "\n":
                chars[i] = " "
        elif state == "single":
            if text[i] == "'":
                if text[i : i + 2] == "''":
                    i += 2
                    continue
                state = "normal"
        elif state == "double":
            if text[i] == '"':
                if text[i : i + 2] == '""':
                    i += 2
                    continue
                state = "normal"
        elif state == "dollar":
            if text.startswith(tag, i):
                i += len(tag)
                state = "normal"
                continue
        elif pair == "--":
            chars[i : i + 2] = "  "
            i += 2
            state = "line"
            continue
        elif pair == "/*":
            chars[i : i + 2] = "  "
            i += 2
            state = "block"
            continue
        elif text[i] == "'":
            state = "single"
        elif text[i] == '"':
            state = "double"
        elif text[i] == "$":
            match = re.match(r'\$[A-Za-z_][\w]*\$|\$\$', text[i:])
            if match:
                tag = match.group()
                i += len(tag)
                state = "dollar"
                continue
        elif text[i] == ";":
            starts.append(i + 1)
        i += 1
    clean = "".join(chars)
    return [
        (start, clean[start:end])
        for start, end in zip(starts, starts[1:] + [len(clean)])
        if clean[start:end].strip()
    ]


def _discover_files(root: Path) -> tuple[list[Path], list[Path]]:
    sql: list[Path] = []
    client: list[Path] = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for filename in names:
            path = Path(directory) / filename
            rel = path.relative_to(root)
            if path.suffix.lower() == ".sql":
                sql.append(path)
            elif filename == ".env.example":
                client.append(path)
            elif path.suffix.lower() in CLIENT_EXTENSIONS and "src" in rel.parts[:-1]:
                client.append(path)
    return (
        sorted(sql, key=lambda p: (p.name.lower(), p.as_posix().lower())),
        sorted(client, key=lambda p: p.as_posix().lower()),
    )


def _secret_offsets(text: str, env_example: bool) -> list[int]:
    offsets: list[int] = []
    for match in re.finditer(r'[^\n]*', text):
        line = match.group()
        if not line.strip() or line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        jwt = JWT.search(line)
        if jwt:
            offsets.append(match.start() + jwt.start())
            continue
        secret = SECRET_NAME.search(line)
        role = SERVICE_ROLE.search(line)
        if env_example:
            if secret:
                assignment = re.search(r'=\s*[\'"]?([^\'"\s#]+)', line[secret.end() :])
                if assignment and not PLACEHOLDER.match(assignment.group(1)):
                    offsets.append(match.start() + secret.start())
        elif secret or role:
            offsets.append(match.start() + (secret or role).start())
    return offsets


def _load_ignore_config(root: Path) -> dict[str, Any]:
    """Load optional .rlsguardignore.json (Pro feature)."""
    cfg_path = root / ".rlsguardignore.json"
    if not cfg_path.is_file():
        return {"present": False, "ignore_rules": [], "ignore_paths": []}
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"present": True, "ignore_rules": [], "ignore_paths": []}
    return {
        "present": True,
        "ignore_rules": [str(r).upper() for r in raw.get("ignore_rules", [])],
        "ignore_paths": [str(p) for p in raw.get("ignore_paths", [])],
    }


def _inline_ignored_rules(file_text: str, line_number: int) -> set[str]:
    """Return rule IDs ignored on line_number or the line immediately above it."""
    lines = file_text.splitlines()
    ignored: set[str] = set()
    for idx in (line_number - 1, line_number - 2):
        if 0 <= idx < len(lines):
            m = INLINE_IGNORE.search(lines[idx])
            if m:
                for token in re.split(r'[,\s]+', m.group(1).strip()):
                    if token:
                        ignored.add(token.upper())
    return ignored


def verify_pro_license(
    license_key: str | None,
    product_permalink: str = GUMROAD_PRODUCT_PERMALINK,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Verify optional Gumroad Pro license key against Gumroad License API.

    Gracefully skipped with zero network calls when no key is provided.
    Never returns or logs the raw license key.
    """
    key = (license_key or "").strip()
    if not key:
        return {"active": False, "mode": "free", "reason": "no_key"}

    payload = urllib.parse.urlencode(
        {
            "product_permalink": product_permalink,
            "license_key": key,
            "increment_uses_count": "false",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        GUMROAD_VERIFY_URL,
        data=payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": f"supabase-rls-guard-action/{TOOL_VERSION}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return {
            "active": False,
            "mode": "free",
            "reason": f"http_{exc.code}",
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return {
            "active": False,
            "mode": "free",
            "reason": "verification_unavailable",
        }

    purchase = body.get("purchase") or {}
    if body.get("success") is True and not purchase.get("refunded") and not purchase.get("chargebacked"):
        return {
            "active": True,
            "mode": "pro",
            "reason": "verified",
        }
    return {
        "active": False,
        "mode": "free",
        "reason": "invalid_or_refunded",
    }


def compute_score(findings: Sequence[Finding]) -> int:
    """Compute a deterministic 0-100 security score."""
    score = 100
    for f in findings:
        if f.severity == "CRITICAL":
            score -= 25
        elif f.severity == "HIGH":
            score -= 15
        else:
            score -= 5
    return max(0, score)


def generate_remediation_sql(findings: Sequence[Finding]) -> str:
    """Generate a ready-to-review SQL remediation patch for SQL findings (Pro)."""
    lines = [
        "-- Auto-generated by Supabase RLS Guard Action (Pro)",
        "-- Review tenant predicates (e.g. user_id / org_id) before applying in production.",
        "BEGIN;",
        "",
    ]
    seen_tables: set[str] = set()
    seen_funcs: set[str] = set()
    added = 0

    for f in findings:
        if f.rule_id == "RLS-001" and f.resource:
            table_name = f.resource
            if table_name not in seen_tables:
                seen_tables.add(table_name)
                lines.append(f"-- Fix {f.rule_id} ({f.file}:{f.line})")
                lines.append(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;")
                lines.append(
                    f"CREATE POLICY \"{table_name.split('.')[-1]}_owner_select\" ON {table_name} "
                    f"FOR SELECT TO authenticated USING (user_id = auth.uid());"
                )
                lines.append("")
                added += 1
        elif f.rule_id == "RLS-002" and f.resource:
            parts = f.resource.split("|", 1)
            policy_name = parts[0]
            table_name = parts[1] if len(parts) > 1 else "public.<table>"
            lines.append(f"-- Fix {f.rule_id} ({f.file}:{f.line})")
            lines.append(f"DROP POLICY IF EXISTS {policy_name} ON {table_name};")
            lines.append(
                f"CREATE POLICY {policy_name} ON {table_name} FOR SELECT TO authenticated "
                f"USING (user_id = auth.uid());"
            )
            lines.append("")
            added += 1
        elif f.rule_id == "RPC-001" and f.resource:
            func_name = f.resource
            if func_name not in seen_funcs:
                seen_funcs.add(func_name)
                lines.append(f"-- Fix {f.rule_id} ({f.file}:{f.line})")
                lines.append(
                    f"-- Add SET search_path = public, pg_temp and an auth.uid() guard to {func_name}"
                )
                lines.append(f"REVOKE ALL ON FUNCTION {func_name} FROM PUBLIC;")
                lines.append("")
                added += 1

    if added == 0:
        lines.append("-- No automatic SQL DDL patches required for the detected findings.")
        lines.append("")

    lines.append("COMMIT;")
    return "\n".join(lines) + "\n"


def audit_directory(
    target: str | Path,
    pro_active: bool = False,
) -> dict[str, Any]:
    """Scan a directory and return findings, counts, score, and optional Pro patch."""
    root = Path(target).resolve()
    if not root.is_dir():
        raise ValueError(f"Target is not a directory: {target}")

    sql_files, client_files = _discover_files(root)
    ignore_cfg = _load_ignore_config(root)

    findings: list[Finding] = []
    file_texts: dict[str, str] = {}
    tables: list[tuple[Path, str, int, str]] = []
    enabled: set[str] = set()
    functions: set[str] = set()

    for path in sql_files:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        rel_str = path.relative_to(root).as_posix()
        file_texts[rel_str] = text
        for start, statement in _sql_statements(text):
            for match in TABLE_CREATE.finditer(statement):
                tables.append((path, text, start + match.start(), _name(match.group(1))))
            for match in TABLE_ENABLE.finditer(statement):
                enabled.add(_name(match.group(1)))

            policy = POLICY_CREATE.search(statement)
            if policy and TRUE_CLAUSE.search(statement):
                to_roles = re.search(
                    r'\bTO\s+([^\n]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|;|$)',
                    statement,
                    re.I | re.S,
                )
                roles = (
                    {r.strip().lower() for r in re.split(r'[\s,]+', to_roles.group(1)) if r.strip()}
                    if to_roles
                    else set()
                )
                if "authenticated" not in roles or bool(roles & {"anon", "public"}):
                    findings.append(
                        _finding(
                            "RLS-002",
                            path,
                            root,
                            text,
                            start + policy.start(),
                            resource=f"{policy.group(1)}|{policy.group(2)}",
                            name=policy.group(1),
                            table=policy.group(2),
                        )
                    )

            created = FUNCTION_CREATE.search(statement)
            dropped = FUNCTION_DROP.search(statement)
            if created:
                raw_func = created.group(1)
                name = _base_name(raw_func)
                functions.add(name)
                if re.search(r'\bSECURITY\s+DEFINER\b', statement, re.I):
                    has_path = bool(
                        re.search(r'\bSET\s+search_path\s*(?:=|TO)\s*[^;\n]+', statement, re.I)
                    )
                    has_guard = bool(
                        re.search(
                            r'auth\.uid\s*\(|current_user_role\b|auth\.role\s*\(|current_setting\s*\(\s*[\'"]request\.jwt',
                            statement,
                            re.I,
                        )
                    )
                    if not (has_path and has_guard):
                        findings.append(
                            _finding(
                                "RPC-001",
                                path,
                                root,
                                text,
                                start + created.start(),
                                resource=raw_func,
                            )
                        )
            elif dropped:
                functions.discard(_base_name(dropped.group(1)))

    for path, text, offset, name in tables:
        if name not in enabled:
            findings.append(
                _finding(
                    "RLS-001",
                    path,
                    root,
                    text,
                    offset,
                    resource=name,
                    name=name.rsplit(".", 1)[-1],
                )
            )

    for path in client_files:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        rel_str = path.relative_to(root).as_posix()
        file_texts[rel_str] = text
        is_env = path.name == ".env.example"
        for offset in _secret_offsets(text, is_env):
            findings.append(_finding("SEC-001", path, root, text, offset))
        if not is_env:
            for match in RPC_CALL.finditer(text):
                name = match.group(1).lower()
                if name not in functions:
                    findings.append(
                        _finding(
                            "RPC-002",
                            path,
                            root,
                            text,
                            match.start(),
                            resource=name,
                            name=name,
                        )
                    )

    suppressed_count = 0
    if pro_active:
        filtered: list[Finding] = []
        ignore_rules = set(ignore_cfg["ignore_rules"])
        ignore_paths = ignore_cfg["ignore_paths"]
        for f in findings:
            if f.rule_id in ignore_rules:
                suppressed_count += 1
                continue
            if any(fnmatch.fnmatch(f.file, pat) for pat in ignore_paths):
                suppressed_count += 1
                continue
            inline = _inline_ignored_rules(file_texts.get(f.file, ""), f.line)
            if f.rule_id in inline or "ALL" in inline:
                suppressed_count += 1
                continue
            filtered.append(f)
        findings = filtered

    findings.sort(key=lambda f: (f.rule_id, f.file, f.line, f.snippet))
    counts = Counter(f.severity for f in findings)
    score = compute_score(findings)

    result: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pro_active": pro_active,
        "score": score,
        "summary": {
            "total": len(findings),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "files_scanned": len(sql_files) + len(client_files),
            "suppressed": suppressed_count,
            "ignore_config_detected": ignore_cfg["present"],
        },
        "findings": [f.as_dict() for f in findings],
        "_finding_objects": findings,
    }
    if pro_active:
        result["remediation_sql"] = generate_remediation_sql(findings)
    return result


def render_json(audit_result: dict[str, Any]) -> str:
    payload = {k: v for k, v in audit_result.items() if not k.startswith("_")}
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_sarif(audit_result: dict[str, Any]) -> str:
    """Render SARIF 2.1.0 JSON compatible with GitHub Code Scanning."""
    findings: list[Finding] = audit_result["_finding_objects"]
    sarif_rules = [
        {
            "id": rule.rule_id,
            "name": rule.rule_id.replace("-", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {
                "text": rule.fix,
                "markdown": f"**Recommended fix:**\n\n```sql\n{rule.fix}\n```",
            },
            "defaultConfiguration": {"level": rule.sarif_level},
            "properties": {
                "tags": ["security", "supabase", "postgres", "rls"],
                "precision": "high",
                "security-severity": rule.security_severity,
            },
        }
        for rule in RULES.values()
    ]

    sarif_results = [
        {
            "ruleId": f.rule_id,
            "level": RULES[f.rule_id].sarif_level,
            "message": {"text": f"{f.title}. Fix: {f.fix}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
        }
        for f in findings
    ]

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "informationUri": TOOL_INFO_URI,
                        "semanticVersion": TOOL_VERSION,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n"


def render_markdown(audit_result: dict[str, Any], fail_on: str = "critical") -> str:
    """Render a clean PR comment / GitHub Step Summary in Markdown."""
    summary = audit_result["summary"]
    findings: list[Finding] = audit_result["_finding_objects"]
    score = audit_result["score"]
    pro_active = audit_result["pro_active"]
    will_fail = should_fail(audit_result, fail_on)

    status_badge = "FAIL" if will_fail else "PASS"
    mode_label = "Pro" if pro_active else "Free (OSS)"

    lines = [
        PR_COMMENT_MARKER,
        f"## Supabase RLS Guard Audit — `{status_badge}` (Score: `{score}/100`)",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Security Score** | `{score}/100` |",
        f"| **Critical Findings** | `{summary['critical']}` |",
        f"| **High Findings** | `{summary['high']}` |",
        f"| **Total Findings** | `{summary['total']}` |",
        f"| **Files Scanned** | `{summary['files_scanned']}` |",
        f"| **Fail Gate (`fail-on`)** | `{fail_on}` |",
        f"| **Mode** | `{mode_label}` |",
        "",
    ]

    if not findings:
        lines.extend(
            [
                "All 5 static Supabase security rules passed (`RLS-001`, `RLS-002`, `RPC-001`, `RPC-002`, `SEC-001`).",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "### Findings",
                "",
                "| Rule | Severity | Location | Issue |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in findings:
            lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.file}:{f.line}` | {f.title} |")
        lines.append("")
        lines.append("<details>")
        lines.append("<summary>View snippets and recommended fixes</summary>")
        lines.append("")
        for f in findings:
            safe_snippet = f.snippet.replace("```", "` ` `")
            lines.extend(
                [
                    f"#### `{f.rule_id}` ({f.severity}) — `{f.file}:{f.line}`",
                    "",
                    "```text",
                    safe_snippet,
                    "```",
                    "",
                    f"**Fix:** {f.fix}",
                    "",
                ]
            )
        lines.append("</details>")
        lines.append("")

    if pro_active and audit_result.get("remediation_sql"):
        lines.extend(
            [
                "### Pro Auto-Generated SQL Remediation Patch",
                "",
                "```sql",
                audit_result["remediation_sql"].rstrip(),
                "```",
                "",
            ]
        )
    elif not pro_active:
        if summary.get("ignore_config_detected"):
            lines.extend(
                [
                    "> Note: `.rlsguardignore.json` detected. Add `pro-license-key` to enable custom ignore rules and auto-generated SQL remediation patches.",
                    "",
                ]
            )
        lines.extend(
            [
                "---",
                (
                    f"Need multi-tenant RLS templates, custom ignore rules, and auto-generated SQL patches in CI? "
                    f"[Get the Supabase RLS Pro Kit ($99 one-time)]({GUMROAD_PRO_URL}) · "
                    f"Using Cursor or Claude? [Run the Apify Standby MCP Auditor ($0.05/audit)]({APIFY_MCP_URL})"
                ),
                "",
            ]
        )

    return "\n".join(lines)


def should_fail(audit_result: dict[str, Any], fail_on: str) -> bool:
    summary = audit_result["summary"]
    if fail_on == "critical":
        return summary["critical"] > 0
    if fail_on == "high":
        return (summary["critical"] + summary["high"]) > 0
    if fail_on == "none":
        return False
    raise ValueError(f"Invalid fail-on threshold: {fail_on}")


def _write_github_outputs(
    output_path: str,
    audit_result: dict[str, Any],
    sarif_path: str,
    exit_code: int,
) -> None:
    lines = [
        f"score={audit_result['score']}",
        f"findings-count={audit_result['summary']['total']}",
        f"critical-count={audit_result['summary']['critical']}",
        f"sarif-path={sarif_path}",
        f"exit-code={exit_code}",
    ]
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def post_pr_comment(markdown_body: str, timeout: float = 10.0) -> bool:
    """Create or update a single PR comment using GitHub REST API (stdlib only)."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")

    if not token or not repo or not event_path or not Path(event_path).is_file():
        return False

    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        pr_number = event.get("pull_request", {}).get("number") or event.get("number")
        if not pr_number:
            return False
    except (OSError, json.JSONDecodeError):
        return False

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"supabase-rls-guard-action/{TOOL_VERSION}",
    }

    existing_id: int | None = None
    list_url = f"{api_url}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    try:
        req = urllib.request.Request(list_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            comments = json.loads(resp.read().decode("utf-8", errors="replace"))
        for comment in comments:
            if PR_COMMENT_MARKER in (comment.get("body") or ""):
                existing_id = comment.get("id")
                break
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return False

    payload = json.dumps({"body": markdown_body}).encode("utf-8")
    post_headers = {**headers, "Content-Type": "application/json"}
    if existing_id is not None:
        target_url = f"{api_url}/repos/{repo}/issues/comments/{existing_id}"
        method = "PATCH"
    else:
        target_url = f"{api_url}/repos/{repo}/issues/{pr_number}/comments"
        method = "POST"

    try:
        req = urllib.request.Request(target_url, data=payload, headers=post_headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="supabase-rls-guard",
        description="Zero-dependency static auditor for Supabase RLS, RPCs, and client secrets.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory to audit (default: current directory).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "none"),
        default="critical",
        help="Minimum severity that causes a non-zero exit code (default: critical).",
    )
    parser.add_argument(
        "--format",
        choices=("md", "json", "sarif"),
        default="md",
        help="Primary stdout output format (default: md).",
    )
    parser.add_argument("--json-file", default="", help="Optional path to write JSON report.")
    parser.add_argument("--sarif-file", default="", help="Optional path to write SARIF 2.1.0 report.")
    parser.add_argument("--markdown-file", default="", help="Optional path to write Markdown summary.")
    parser.add_argument("--patch-file", default="", help="Optional path to write Pro SQL patch.")
    parser.add_argument(
        "--pro-license-key",
        "--gumroad-license-key",
        dest="pro_license_key",
        default="",
        help="Optional Gumroad Pro license key (or set PRO_LICENSE_KEY / GUMROAD_LICENSE_KEY).",
    )
    parser.add_argument(
        "--github-output",
        default="",
        help="Optional path to GitHub Actions GITHUB_OUTPUT file.",
    )
    parser.add_argument(
        "--post-pr-comment",
        action="store_true",
        help="Post or update the Markdown audit summary on the current GitHub Pull Request.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"Error: target directory not found: {args.path}", file=sys.stderr)
        return 2

    license_key = (
        args.pro_license_key
        or os.environ.get("PRO_LICENSE_KEY", "")
        or os.environ.get("GUMROAD_LICENSE_KEY", "")
    )
    license_status = verify_pro_license(license_key)
    pro_active = bool(license_status["active"])
    if license_key.strip() and not pro_active:
        print(
            f"Notice: Pro license verification returned '{license_status['reason']}'; "
            "continuing in Free OSS mode.",
            file=sys.stderr,
        )

    audit_result = audit_directory(target, pro_active=pro_active)
    md_out = render_markdown(audit_result, fail_on=args.fail_on)
    json_out = render_json(audit_result)
    sarif_out = render_sarif(audit_result)

    if args.json_file:
        p = Path(args.json_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json_out, encoding="utf-8")

    sarif_written = ""
    if args.sarif_file:
        p = Path(args.sarif_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(sarif_out, encoding="utf-8")
        sarif_written = str(p)

    if args.markdown_file:
        p = Path(args.markdown_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md_out, encoding="utf-8")

    if args.patch_file and pro_active and audit_result.get("remediation_sql"):
        p = Path(args.patch_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(audit_result["remediation_sql"], encoding="utf-8")

    if args.format == "md":
        sys.stdout.write(md_out)
    elif args.format == "json":
        sys.stdout.write(json_out)
    elif args.format == "sarif":
        sys.stdout.write(sarif_out)

    exit_code = 1 if should_fail(audit_result, args.fail_on) else 0

    gh_output = args.github_output or os.environ.get("GITHUB_OUTPUT", "")
    if gh_output:
        _write_github_outputs(gh_output, audit_result, sarif_written, exit_code)

    if args.post_pr_comment:
        posted = post_pr_comment(md_out)
        if not posted:
            print(
                "Notice: Skipped PR comment (missing pull_request context or pull-requests: write permission).",
                file=sys.stderr,
            )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
