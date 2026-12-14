#!/usr/bin/env python3
"""Deterministic multi-language C4 Architecture & Code Extractor for Arch Atlas.

Pure Python 3 standard library only — zero external packages, zero LLM calls.
Produces zero-secret C4 graphs (L1..L4), code file outlines, routes, tables, and flows
indexed by real Git commit dates, release tags, and commit messages.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "dist", "build", "out", ".next",
    ".svelte-kit", ".nuxt", ".venv", "venv", "env", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".cache", "target", "bin", "obj", ".turbo", ".vercel",
    "coverage", "playwright-report", "test-results", ".terraform",
}
SKIP_FILE_PATTERNS = (
    ".env", ".sqlite", ".db", ".pem", ".key", ".p12", ".pfx", ".crt",
    ".min.js", ".min.css", ".map", ".lock", "-lock.json",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".wav", ".zip", ".tar",
)
SECRET_DIRS = {"secrets", ".secrets", "private"}
SUPPORTED_EXTS = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "jsx",
    ".mjs": "javascript",
    ".svelte": "svelte",
    ".cs": "csharp",
    ".lean": "lean",
    ".rs": "rust",
    ".go": "go",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".toml": "toml",
    ".json": "json",
    ".conf": "nginx",
    ".sh": "shell",
    ".sql": "sql",
    ".md": "markdown",
}

REDACT_PATTERNS = [
    re.compile(r"(gh[pousr]_[A-Za-z0-9_]{12,})"),
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/-]{12,}", re.I),
    re.compile(r'((?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*["\'])([^"\'\n]{6,})(["\'])', re.I),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"),
]


def redact_text(text: str) -> str:
    out = text
    out = REDACT_PATTERNS[0].sub("[REDACTED_GH_TOKEN]", out)
    out = REDACT_PATTERNS[1].sub("[REDACTED_API_KEY]", out)
    out = REDACT_PATTERNS[2].sub(r"\1[REDACTED_TOKEN]", out)
    out = REDACT_PATTERNS[3].sub(r"\1[REDACTED]\3", out)
    out = REDACT_PATTERNS[4].sub("[REDACTED_PRIVATE_KEY]", out)
    return out


def parse_simple_yaml(raw: str) -> dict[str, Any]:
    """Parse clean YAML subset (.arch.yml) using pure stdlib."""
    lines: list[tuple[int, str]] = []
    for line in raw.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        # Strip inline comment outside quotes
        in_sq = False
        in_dq = False
        clean_chars = []
        for idx, ch in enumerate(line):
            if ch == "'" and not in_dq:
                in_sq = not in_sq
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
            elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1].isspace()):
                break
            clean_chars.append(ch)
        clean = "".join(clean_chars).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        lines.append((indent, clean.strip()))

    def parse_scalar(val: str) -> Any:
        v = val.strip()
        if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
            return v[1:-1]
        if v.lower() == "true":
            return True
        if v.lower() == "false":
            return False
        if v.lower() in ("null", "~", ""):
            return ""
        if re.fullmatch(r"-?\d+", v):
            return int(v)
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            if not inner:
                return []
            return [parse_scalar(x) for x in inner.split(",")]
        return v

    def parse_block(i: int, min_indent: int) -> tuple[Any, int]:
        if i >= len(lines):
            return {}, i
        if lines[i][1].startswith("- "):
            arr: list[Any] = []
            list_indent = lines[i][0]
            while i < len(lines) and lines[i][0] == list_indent and lines[i][1].startswith("- "):
                rest = lines[i][1][2:].strip()
                i += 1
                if ":" in rest and not rest.startswith(('"', "'", "http://", "https://")):
                    k, v = rest.split(":", 1)
                    obj: dict[str, Any] = {k.strip(): parse_scalar(v) if v.strip() else ""}
                    if v.strip() == "" and i < len(lines) and lines[i][0] > list_indent + 2:
                        nested, i = parse_block(i, lines[i][0])
                        obj[k.strip()] = nested
                    if i < len(lines) and lines[i][0] > list_indent and not lines[i][1].startswith("- "):
                        extra, i = parse_block(i, lines[i][0])
                        if isinstance(extra, dict):
                            obj.update(extra)
                    arr.append(obj)
                elif not rest and i < len(lines) and lines[i][0] > list_indent:
                    nested, i = parse_block(i, lines[i][0])
                    arr.append(nested)
                else:
                    arr.append(parse_scalar(rest))
            return arr, i

        mapping: dict[str, Any] = {}
        while i < len(lines):
            ind, content = lines[i]
            if ind < min_indent:
                break
            if content.startswith("- "):
                break
            if ":" not in content:
                i += 1
                continue
            key, val = content.split(":", 1)
            key = key.strip()
            val_s = val.strip()
            i += 1
            if val_s:
                mapping[key] = parse_scalar(val_s)
            elif i < len(lines) and lines[i][0] > ind:
                child, i = parse_block(i, lines[i][0])
                mapping[key] = child
            else:
                mapping[key] = []
        return mapping, i

    parsed, _ = parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def is_safe_path(rel_path: Path) -> bool:
    parts = [p.lower() for p in rel_path.parts]
    for p in parts[:-1]:
        if p in SKIP_DIRS or p in SECRET_DIRS:
            return False
    name = parts[-1] if parts else ""
    if not name or name.startswith(".env"):
        return False
    if any(name.endswith(pat) for pat in SKIP_FILE_PATTERNS):
        return False
    return True


def infer_language(path: Path) -> str:
    if path.name.startswith("Dockerfile"):
        return "dockerfile"
    return SUPPORTED_EXTS.get(path.suffix.lower(), path.suffix.lstrip(".").lower() or "text")


def analyze_python(src: str) -> tuple[list[str], list[str], list[str]]:
    symbols: list[str] = []
    routes: list[str] = []
    tables: list[str] = []
    seen_sym, seen_rt, seen_tb = set(), set(), set()
    try:
        tree = ast.parse(src)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                end = getattr(node, "end_lineno", node.lineno)
                sig = f"{node.name} (L{node.lineno}-{end})"
                if sig not in seen_sym:
                    seen_sym.add(sig)
                    symbols.append(sig)
                if isinstance(node, ast.ClassDef):
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            cend = getattr(child, "end_lineno", child.lineno)
                            msig = f"{node.name}.{child.name} (L{child.lineno}-{cend})"
                            if msig not in seen_sym:
                                seen_sym.add(msig)
                                symbols.append(msig)
    except SyntaxError:
        pass

    route_pats = [
        r'path\s*==\s*["\'](/[^"\']+)["\']',
        r're\.(?:fullmatch|match)\(\s*r?["\'](\^?/?[^"\']+)["\']',
        r'@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\(\s*["\']([^"\']+)["\']',
    ]
    for pat in route_pats:
        for m in re.finditer(pat, src):
            rt = m.group(1)
            if rt and rt not in seen_rt:
                seen_rt.add(rt)
                routes.append(rt)

    for m in re.finditer(r"CREATE\s+(?:VIRTUAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"]?([A-Za-z0-9_]+)[`\"]?", src, re.I):
        tb = m.group(1)
        if tb and tb not in seen_tb:
            seen_tb.add(tb)
            tables.append(tb)

    return symbols[:50], routes[:40], tables[:30]


def analyze_js_ts_svelte(src: str, rel_str: str) -> tuple[list[str], list[str], list[str]]:
    symbols: list[str] = []
    routes: list[str] = []
    tables: list[str] = []
    seen_sym, seen_rt, seen_tb = set(), set(), set()

    patterns = [
        r"export\s+(?:async\s+)?function\s+([A-Za-z0-9_]+)",
        r"export\s+(?:default\s+)?(?:class|interface|type)\s+([A-Za-z0-9_]+)",
        r"export\s+const\s+([A-Za-z0-9_]+)\s*=",
        r"(?:^|\n)(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(",
    ]
    for pat in patterns:
        for m in re.finditer(pat, src):
            name = m.group(1)
            line_no = src[:m.start()].count("\n") + 1
            sig = f"{name}() (L{line_no})"
            if name not in seen_sym:
                seen_sym.add(name)
                symbols.append(sig)

    for m in re.finditer(r"(?:app|router|fastify|server)\.(get|post|put|patch|delete|all)\(\s*['\"`]([^'\"`]+)['\"`]", src, re.I):
        rt = f"{m.group(1).upper()} {m.group(2)}"
        if rt not in seen_rt:
            seen_rt.add(rt)
            routes.append(rt)

    # SvelteKit / Next.js file-system routes
    if "+server." in rel_str or "/api/" in rel_str and rel_str.endswith((".ts", ".js")):
        norm = "/" + re.sub(r"^.*?routes/", "", rel_str)
        norm = re.sub(r"/\+server\.(ts|js)$", "", norm)
        if norm and norm not in seen_rt:
            seen_rt.add(norm)
            routes.append(norm)

    # Convex tables & functions
    for m in re.finditer(r"([A-Za-z0-9_]+)\s*:\s*defineTable\s*\(", src):
        tb = m.group(1)
        if tb not in seen_tb:
            seen_tb.add(tb)
            tables.append(tb)

    return symbols[:50], routes[:40], tables[:30]


def analyze_other(src: str, lang: str) -> tuple[list[str], list[str], list[str]]:
    symbols: list[str] = []
    routes: list[str] = []
    tables: list[str] = []
    if lang == "csharp":
        for m in re.finditer(r"\b(?:class|interface|record|struct|enum)\s+([A-Za-z0-9_]+)", src):
            symbols.append(f"{m.group(1)} (L{src[:m.start()].count(chr(10))+1})")
        for m in re.finditer(r"\b(?:public|private|internal|protected)\s+(?:static\s+|async\s+|virtual\s+|override\s+)*[A-Za-z0-9_<>\[\]]+\s+([A-Za-z0-9_]+)\s*\(", src):
            symbols.append(f"{m.group(1)}()")
    elif lang == "lean":
        for m in re.finditer(r"^(?:theorem|lemma|def|structure|inductive|class|abbrev)\s+([A-Za-z0-9_.']+)", src, re.M):
            symbols.append(f"{m.group(1)} (L{src[:m.start()].count(chr(10))+1})")
    elif lang in ("rust", "go"):
        for m in re.finditer(r"\b(?:fn|func|struct|type|impl)\s+([A-Za-z0-9_]+)", src):
            symbols.append(f"{m.group(1)} (L{src[:m.start()].count(chr(10))+1})")
    elif lang == "sql":
        for m in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"]?([A-Za-z0-9_]+)[`\"]?", src, re.I):
            tables.append(m.group(1))
    elif lang == "nginx":
        for m in re.finditer(r"server_name\s+([^;]+);", src):
            for h in m.group(1).split():
                routes.append(f"HOST {h}")
        for m in re.finditer(r"location\s+(?:~\^?|=\s*)?([^\s{]+)", src):
            routes.append(m.group(1))
    return symbols[:50], routes[:40], tables[:30]


def parse_compose_services(raw: str) -> list[dict[str, str]]:
    services: list[dict[str, str]] = []
    in_services = False
    cur_svc: dict[str, str] | None = None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if indent == 0:
            in_services = s.startswith("services:")
            if cur_svc:
                services.append(cur_svc)
                cur_svc = None
            continue
        if not in_services:
            continue
        if indent == 2 and s.endswith(":"):
            if cur_svc:
                services.append(cur_svc)
            cur_svc = {"name": s[:-1].strip(), "image": "", "build": "", "ports": ""}
        elif indent >= 4 and cur_svc:
            if s.startswith("image:"):
                cur_svc["image"] = s.split(":", 1)[1].strip().strip("'\"")
            elif s.startswith("container_name:"):
                cur_svc["container"] = s.split(":", 1)[1].strip().strip("'\"")
            elif s.startswith("build:"):
                b = s.split(":", 1)[1].strip()
                if b:
                    cur_svc["build"] = b
    if cur_svc:
        services.append(cur_svc)
    return services


def detect_tech_stack(files: list[dict[str, Any]], root: Path) -> list[str]:
    stack: list[str] = []
    seen = set()

    def add(name: str):
        if name not in seen:
            seen.add(name)
            stack.append(name)

    langs = {f["language"] for f in files}
    paths = [f["path"].lower() for f in files]
    if "python" in langs:
        add("Python")
    if "typescript" in langs or "tsx" in langs:
        add("TypeScript")
    elif "javascript" in langs or "jsx" in langs:
        add("JavaScript")
    if "svelte" in langs:
        add("SvelteKit")
    if "csharp" in langs:
        add("C# / .NET")
    if "lean" in langs:
        add("Lean 4")
    if "rust" in langs:
        add("Rust")
    if "go" in langs:
        add("Go")
    if any("dockerfile" in p or "compose" in p for p in paths):
        add("Docker")
    if any("wrangler." in p for p in paths):
        add("Cloudflare Workers")
    if any("convex/" in p for p in paths):
        add("Convex")
    if any(f.get("tables") for f in files):
        add("SQLite / SQL")
    if (root / "package.json").is_file():
        try:
            pkg = json.loads((root / "package.json").read_text(encoding="utf-8", errors="replace"))
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            if "react" in deps:
                add("React")
            if "next" in deps:
                add("Next.js")
            if "express" in deps:
                add("Express")
            if "vite" in deps:
                add("Vite")
            if "chart.js" in deps:
                add("Chart.js")
        except Exception:
            pass
    return stack[:12]


def git_run(repo: Path, args: list[str]) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def git_meta(repo: Path, rev: str = "HEAD") -> dict[str, str]:
    sha = git_run(repo, ["rev-parse", "--short=7", rev])
    full_sha = git_run(repo, ["rev-parse", rev])
    commit_date = git_run(repo, ["show", "-s", "--format=%cI", rev])
    commit_msg = git_run(repo, ["show", "-s", "--format=%s", rev])
    author = git_run(repo, ["show", "-s", "--format=%an", rev])
    tag = git_run(repo, ["describe", "--tags", "--exact-match", rev])
    branch = os.environ.get("GITHUB_REF_NAME") or git_run(repo, ["rev-parse", "--abbrev-ref", "HEAD"]) or "main"
    remote = git_run(repo, ["remote", "get-url", "origin"])
    repo_url = ""
    if os.environ.get("GITHUB_REPOSITORY"):
        srv = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
        repo_url = f"{srv}/{os.environ['GITHUB_REPOSITORY']}"
    elif remote:
        m = re.search(r"(?:github\.com[:/])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", remote)
        if m:
            repo_url = f"https://github.com/{m.group(1)}"
    repo_name = repo_url.replace("https://", "") if repo_url else repo.name
    return {
        "commitSha": sha or full_sha[:7],
        "commitDate": commit_date or datetime.now(timezone.utc).isoformat(),
        "commitMessage": commit_msg[:180],
        "releaseTag": tag[:64],
        "branch": branch[:80],
        "author": author[:80],
        "repoUrl": repo_url,
        "repo": repo_name,
    }


def build_projection(
    root: Path,
    slug: str,
    cfg: dict[str, Any],
    meta: dict[str, str],
    subpath: str = "",
) -> dict[str, Any]:
    scan_root = (root / subpath).resolve() if subpath else root.resolve()
    if not scan_root.is_dir():
        scan_root = root.resolve()

    code_files: list[dict[str, Any]] = []
    compose_services: list[dict[str, str]] = []
    workflows: list[str] = []
    nginx_hosts: list[str] = []

    for dirpath, dirnames, filenames in os.walk(scan_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d.lower() not in SECRET_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            fp = Path(dirpath) / fname
            try:
                rel = fp.relative_to(scan_root)
            except ValueError:
                continue
            if not is_safe_path(rel):
                continue
            if fp.stat().st_size > 240_000:
                continue
            lang = infer_language(fp)
            if lang not in SUPPORTED_EXTS.values() and lang != "dockerfile":
                continue
            raw = fp.read_text(encoding="utf-8", errors="replace")
            lines = raw.splitlines()
            rel_str = str(rel).replace("\\", "/")

            symbols: list[str] = []
            routes: list[str] = []
            tables: list[str] = []
            if lang == "python":
                symbols, routes, tables = analyze_python(raw)
            elif lang in ("typescript", "tsx", "javascript", "jsx", "svelte"):
                symbols, routes, tables = analyze_js_ts_svelte(raw, rel_str)
            else:
                symbols, routes, tables = analyze_other(raw, lang)

            if "compose" in fname.lower() and lang == "yaml":
                compose_services.extend(parse_compose_services(raw))
            if ".github/workflows/" in rel_str and lang == "yaml":
                workflows.append(fname)
            if lang == "nginx":
                nginx_hosts.extend([r.replace("HOST ", "") for r in routes if r.startswith("HOST ")])

            excerpt = redact_text("\n".join(lines[:45]))[:2600]
            entry: dict[str, Any] = {
                "path": f"{subpath}/{rel_str}".strip("/") if subpath else rel_str,
                "language": lang,
                "lines": len(lines),
                "symbols": symbols,
            }
            if routes:
                entry["routes"] = routes
            if tables:
                entry["tables"] = tables
            if excerpt:
                entry["excerpt"] = excerpt
            code_files.append(entry)

    # Sort code files by architectural importance (code files with routes/tables/symbols first)
    def score_file(cf: dict[str, Any]) -> tuple[int, int]:
        w = len(cf.get("routes", [])) * 10 + len(cf.get("tables", [])) * 8 + len(cf.get("symbols", [])) * 2
        if cf["language"] in ("python", "typescript", "tsx", "svelte", "csharp", "lean", "rust", "go"):
            w += 25
        return (-w, cf["lines"] * -1)

    code_files.sort(key=score_file)
    code_files_capped = code_files[:150]
    code_files_sorted = sorted(code_files_capped, key=lambda x: x["path"])

    stack = cfg.get("stack") if isinstance(cfg.get("stack"), list) and cfg.get("stack") else detect_tech_stack(code_files, scan_root)
    title = str(cfg.get("title") or slug.replace("-", " ").title())
    live_url = str(cfg.get("liveUrl") or cfg.get("live_url") or "")
    category = str(cfg.get("category") or "Other")
    board_id = str(cfg.get("boardId") or cfg.get("board_id") or "")
    description = str(cfg.get("description") or f"{title} — deterministic C4 & AST code projection.")

    repo_display = meta["repo"]
    if subpath:
        repo_display = f"{meta['repo']} ({subpath})"

    # Build L1/L2/L3/L4 C4 Graph
    boundaries = [
        {"id": "b_external", "label": "Users & Edge", "subtitle": live_url or "CLI / API clients", "level": "all", "tone": "blue"},
        {"id": "b_runtime", "label": "Application Containers", "subtitle": ", ".join(stack[:4]) or "Services", "level": "all", "tone": "green"},
        {"id": "b_components", "label": "Code Modules & Data", "subtitle": f"{len(code_files)} files indexed", "level": "all", "tone": "violet"},
    ]

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    all_routes = sorted({r for f in code_files for r in f.get("routes", [])})[:40]
    all_tables = sorted({t for f in code_files for t in f.get("tables", [])})[:30]

    # L1 Context
    nodes.append({
        "id": "l1_users",
        "name": "Users & Operators",
        "kind": "person",
        "c4Level": "L1",
        "boundaryId": "b_external",
        "technology": "Browser / CLI / API",
        "summary": f"Primary users and automation interacting with {title}.",
        "concern": "ui",
    })
    nodes.append({
        "id": "l1_system",
        "name": title,
        "kind": "system",
        "c4Level": "L1",
        "boundaryId": "b_runtime",
        "technology": " · ".join(stack[:4]) or "Service",
        "summary": description,
        "concern": "ui",
        "contracts": {
            "routes": all_routes[:15],
            "tables": [{"name": t} for t in all_tables[:10]],
        },
    })
    edges.append({
        "id": "e_l1_use",
        "from": "l1_users",
        "to": "l1_system",
        "label": f"Uses ({live_url or 'HTTPS / CLI'})",
        "protocol": "HTTPS / TLS" if live_url else "CLI / IPC",
        "c4Level": "L1",
    })

    # L2 Containers
    l2_ids: list[str] = []
    if compose_services:
        for idx, svc in enumerate(compose_services[:8]):
            nid = f"ctr_{re.sub(r'[^a-z0-9_]', '_', svc['name'].lower())}"
            l2_ids.append(nid)
            is_db = any(k in (svc["name"] + svc.get("image", "")).lower() for k in ("db", "postgres", "redis", "valkey", "sqlite", "mongo"))
            nodes.append({
                "id": nid,
                "name": svc.get("container") or svc["name"],
                "kind": "database" if is_db else "container",
                "c4Level": "L2",
                "parentId": "l1_system",
                "boundaryId": "b_components" if is_db else "b_runtime",
                "technology": svc.get("image") or svc.get("build") or "Docker Service",
                "summary": f"Docker Compose service `{svc['name']}`.",
                "concern": "data" if is_db else "security",
            })
            if idx == 0:
                edges.append({
                    "id": f"e_l2_user_{nid}",
                    "from": "l1_users",
                    "to": nid,
                    "label": live_url or "Requests",
                    "protocol": "HTTPS / HTTP",
                    "c4Level": "L2",
                })
            elif is_db and l2_ids:
                edges.append({
                    "id": f"e_l2_db_{nid}",
                    "from": l2_ids[0],
                    "to": nid,
                    "label": "Reads & writes state",
                    "protocol": "TCP / Volume",
                    "c4Level": "L2",
                })
    else:
        # Synthesize clean L2 containers by directory/role
        fe_files = [f for f in code_files if f["language"] in ("tsx", "jsx", "svelte") or "/static/" in f["path"] or "/frontend/" in f["path"]]
        be_files = [f for f in code_files if f["language"] in ("python", "typescript", "javascript", "csharp", "go", "rust", "lean") and f not in fe_files]

        if fe_files:
            l2_ids.append("ctr_frontend")
            nodes.append({
                "id": "ctr_frontend",
                "name": f"{title} Web UI",
                "kind": "container",
                "c4Level": "L2",
                "parentId": "l1_system",
                "boundaryId": "b_runtime",
                "technology": " · ".join([s for s in stack if s in ("React", "SvelteKit", "Next.js", "Vite", "Chart.js", "TypeScript")] or ["HTML / JS"]),
                "summary": f"Client interface across {len(fe_files)} UI source files.",
                "concern": "ui",
                "files": [{"path": f["path"], "lines": f"L1-{f['lines']}", "symbols": f["symbols"][:8]} for f in fe_files[:6]],
            })
            edges.append({
                "id": "e_l2_u_fe",
                "from": "l1_users",
                "to": "ctr_frontend",
                "label": live_url or "Opens App",
                "protocol": "HTTPS",
                "c4Level": "L2",
            })

        l2_ids.append("ctr_core")
        nodes.append({
            "id": "ctr_core",
            "name": f"{title} Core Service" if fe_files else title,
            "kind": "container",
            "c4Level": "L2",
            "parentId": "l1_system",
            "boundaryId": "b_runtime",
            "technology": " · ".join(stack[:4]) or "Application Code",
            "summary": f"Core application logic, endpoints, and domain modules across {len(be_files or code_files)} files.",
            "concern": "security" if all_routes else "data",
            "contracts": {"routes": all_routes[:20]} if all_routes else undefined_none(),
            "files": [{"path": f["path"], "lines": f"L1-{f['lines']}", "symbols": f["symbols"][:8]} for f in (be_files or code_files)[:8]],
        })
        if fe_files:
            edges.append({
                "id": "e_l2_fe_be",
                "from": "ctr_frontend",
                "to": "ctr_core",
                "label": "API / Data Requests",
                "protocol": "JSON / HTTP",
                "c4Level": "L2",
            })
        else:
            edges.append({
                "id": "e_l2_u_core",
                "from": "l1_users",
                "to": "ctr_core",
                "label": "Invokes / Queries",
                "protocol": "HTTPS / CLI",
                "c4Level": "L2",
            })

        if all_tables:
            nodes.append({
                "id": "ctr_datastore",
                "name": "Database & Persistence",
                "kind": "database",
                "c4Level": "L2",
                "parentId": "l1_system",
                "boundaryId": "b_components",
                "technology": "SQLite / Convex / SQL",
                "summary": f"Persists {len(all_tables)} tables/collections ({', '.join(all_tables[:5])}).",
                "concern": "data",
                "contracts": {"tables": [{"name": t} for t in all_tables[:15]]},
            })
            edges.append({
                "id": "e_l2_core_db",
                "from": "ctr_core",
                "to": "ctr_datastore",
                "label": "Reads & writes records",
                "protocol": "SQL / ORM",
                "c4Level": "L2",
            })

    if workflows:
        nodes.append({
            "id": "ctr_ci",
            "name": "GitHub Actions CI",
            "kind": "external",
            "c4Level": "L2",
            "parentId": "l1_system",
            "boundaryId": "b_external",
            "technology": ", ".join(workflows[:3]),
            "summary": "Automated CI checks and Arch Atlas publishing on merge to main.",
            "concern": "security",
        })
        edges.append({
            "id": "e_l2_ci",
            "from": "ctr_ci",
            "to": l2_ids[0] if l2_ids else "l1_system",
            "label": "Tests & publishes on merge",
            "protocol": "GitHub Actions",
            "c4Level": "L2",
        })

    # L3 Components: group files by top-level directory
    by_mod: dict[str, list[dict[str, Any]]] = {}
    for cf in code_files:
        parts = cf["path"].split("/")
        mod = parts[0] if len(parts) > 1 else "root"
        by_mod.setdefault(mod, []).append(cf)

    parent_l2 = l2_ids[-1] if l2_ids else "l1_system"
    l3_ids: dict[str, str] = {}
    for mod, mfiles in sorted(by_mod.items(), key=lambda kv: -len(kv[1]))[:10]:
        comp_id = f"comp_{re.sub(r'[^a-z0-9_]', '_', mod.lower())}"
        l3_ids[mod] = comp_id
        mod_routes = sorted({r for f in mfiles for r in f.get("routes", [])})[:12]
        mod_tables = sorted({t for f in mfiles for t in f.get("tables", [])})[:12]
        nodes.append({
            "id": comp_id,
            "name": f"{mod}/ module",
            "kind": "component",
            "c4Level": "L3",
            "parentId": parent_l2,
            "boundaryId": "b_components",
            "technology": f"{len(mfiles)} files · {sum(f['lines'] for f in mfiles)} lines",
            "summary": f"Source module `{mod}` containing {', '.join(f['path'].split('/')[-1] for f in mfiles[:4])}.",
            "concern": "data" if mod_tables else ("security" if mod_routes else "ui"),
            "files": [{"path": f["path"], "lines": f"L1-{f['lines']}", "symbols": f["symbols"][:10]} for f in mfiles[:8]],
            "contracts": {
                **({"routes": mod_routes} if mod_routes else {}),
                **({"tables": [{"name": t} for t in mod_tables]} if mod_tables else {}),
            },
        })

    comp_list = list(l3_ids.values())
    for i in range(len(comp_list) - 1):
        edges.append({
            "id": f"e_l3_{i}",
            "from": comp_list[i],
            "to": comp_list[i + 1],
            "label": "Imports / calls",
            "protocol": "Module Boundary",
            "c4Level": "L3",
        })

    # L4 Code nodes: top 24 source files by richness
    for idx, cf in enumerate(code_files_capped[:24]):
        parts = cf["path"].split("/")
        mod = parts[0] if len(parts) > 1 else "root"
        parent_l3 = l3_ids.get(mod, parent_l2)
        code_id = f"code_{idx}_{re.sub(r'[^a-z0-9_]', '_', Path(cf['path']).stem.lower())[:24]}"
        nodes.append({
            "id": code_id,
            "name": Path(cf["path"]).name,
            "kind": "code",
            "c4Level": "L4",
            "parentId": parent_l3,
            "boundaryId": "b_components",
            "technology": f"{cf['language']} · {cf['lines']} lines",
            "summary": f"{cf['path']} ({len(cf['symbols'])} symbols).",
            "concern": "data" if cf.get("tables") else ("security" if cf.get("routes") else "ui"),
            "files": [{"path": cf["path"], "lines": f"L1-{cf['lines']}", "symbols": cf["symbols"][:16]}],
            "contracts": {
                **({"routes": cf["routes"]} if cf.get("routes") else {}),
                **({"tables": [{"name": t} for t in cf["tables"]]} if cf.get("tables") else {}),
            },
        })

    flows = cfg.get("flows") if isinstance(cfg.get("flows"), list) and cfg.get("flows") else [
        {
            "id": "flow_primary",
            "name": "Primary Request Flow",
            "description": f"End-to-end request lifecycle for {title}.",
            "steps": [
                {"edgeId": "e_l1_use", "nodeId": "l1_users", "note": f"Actor accesses {live_url or title}."},
                {"nodeId": l2_ids[0] if l2_ids else "l1_system", "note": "Entry container handles request & delegates cleanly."},
            ],
        }
    ]

    # Clean up None contract keys
    for n in nodes:
        if "contracts" in n and n["contracts"] is None:
            del n["contracts"]

    rev_date = meta["commitDate"]
    return {
        "schemaVersion": "c4-projection/v2",
        "slug": slug,
        "title": title,
        "repo": repo_display,
        "repoUrl": meta["repoUrl"],
        "liveUrl": live_url,
        "category": category,
        "boardId": board_id,
        "stack": stack,
        "description": description,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "commitSha": meta["commitSha"],
        "commitDate": rev_date,
        "commitMessage": meta["commitMessage"],
        "releaseTag": meta["releaseTag"],
        "branch": meta["branch"],
        "author": meta["author"],
        "source": "ci-action" if os.environ.get("GITHUB_ACTIONS") else "local-extract",
        "boundaries": boundaries,
        "nodes": nodes,
        "edges": edges,
        "flows": flows,
        "codeFiles": code_files_sorted,
        "stats": {
            "files": len(code_files),
            "nodes": len(nodes),
            "edges": len(edges),
            "routes": len(all_routes),
            "tables": len(all_tables),
        },
    }


def undefined_none() -> None:
    return None


def publish_payload(arch_url: str, token: str, slug: str, payload: dict[str, Any]) -> dict[str, Any]:
    url = f"{arch_url.rstrip('/')}/api/ci/projections/{urllib.parse.quote(slug)}"
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "bokralabs-arch-actions/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        return json.load(resp)


import urllib.parse  # noqa: E402


def select_history_commits(repo: Path, depth: int, subpath: str = "") -> list[str]:
    if depth <= 1:
        return ["HEAD"]
    args = ["rev-list", "--max-count=120", "HEAD"]
    if subpath:
        args.extend(["--", subpath])
    raw = git_run(repo, args)
    commits = [c for c in raw.splitlines() if c.strip()]
    if not commits:
        return ["HEAD"]
    # Commits returned newest -> oldest; pick oldest -> newest evenly spaced
    if len(commits) <= depth:
        return list(reversed(commits))
    indices = sorted({round(i * (len(commits) - 1) / (depth - 1)) for i in range(depth)})
    selected = [commits[idx] for idx in indices]
    return list(reversed(selected))


def materialize_commit_tree(repo: Path, sha: str, dest: Path) -> None:
    proc = subprocess.run(["git", "-C", str(repo), "archive", sha], capture_output=True, check=True)
    with tarfile.open(fileobj=tempfile.SpooledTemporaryFile()) as _:
        pass
    tar_path = dest.parent / f"{sha}.tar"
    tar_path.write_bytes(proc.stdout)
    with tarfile.open(tar_path, "r") as tf:
        tf.extractall(dest)
    tar_path.unlink(missing_ok=True)


def run_for_target(
    repo: Path,
    slug: str,
    cfg: dict[str, Any],
    subpath: str,
    history: int,
    arch_url: str,
    token: str,
    publish: bool,
    output_dir: Path | None,
) -> list[str]:
    revs = select_history_commits(repo, history, subpath)
    published: list[str] = []
    for rev in revs:
        meta = git_meta(repo, rev)
        if rev == "HEAD" or rev == git_run(repo, ["rev-parse", "HEAD"]):
            payload = build_projection(repo, slug, cfg, meta, subpath)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                td = Path(tmp) / "src"
                td.mkdir(parents=True, exist_ok=True)
                materialize_commit_tree(repo, rev, td)
                payload = build_projection(td, slug, cfg, meta, subpath)
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            out_file = output_dir / f"{slug}-{meta['commitSha'] or 'head'}.json"
            out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if publish:
            res = publish_payload(arch_url, token, slug, payload)
            print(f"PUBLISHED slug={slug} sha={meta['commitSha']} date={meta['commitDate'][:10]} revId={res.get('revisionId')} total={res.get('totalRevisions')}")
        else:
            print(f"DRY-RUN slug={slug} sha={meta['commitSha']} date={meta['commitDate'][:10]} nodes={len(payload['nodes'])} files={len(payload['codeFiles'])}")
        published.append(slug)
    return published


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Path to git repository root")
    parser.add_argument("--slug", default="", help="Override projection slug")
    parser.add_argument("--config", default=".arch.yml", help="Path to .arch.yml relative to repo")
    parser.add_argument("--subpath", default="", help="Optional subdirectory inside monorepo")
    parser.add_argument("--history", type=int, default=1, help="Number of historical commits to extract")
    parser.add_argument("--arch-url", default=os.environ.get("ARCH_URL", "https://arch.egouda.xyz"))
    parser.add_argument("--token-file", default="", help="Optional bearer token file path")
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--out-dir", default="", help="Write extracted JSON snapshots to directory")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    cfg_path = repo / args.config
    cfg: dict[str, Any] = {}
    if cfg_path.is_file():
        cfg = parse_simple_yaml(cfg_path.read_text(encoding="utf-8", errors="replace"))

    token = os.environ.get("ARCH_PUBLISH_TOKEN", "").strip()
    if not token and args.token_file:
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    if args.publish and not args.dry_run and not token:
        raise SystemExit("ARCH_PUBLISH_TOKEN or --token-file is required when --publish is set")

    out_dir = Path(args.out_dir) if args.out_dir else None
    publish = bool(args.publish and not args.dry_run)

    targets: list[tuple[str, dict[str, Any], str]] = []
    if not args.slug and not args.subpath and isinstance(cfg.get("services"), list) and cfg["services"]:
        for item in cfg["services"]:
            if not isinstance(item, dict):
                continue
            s_slug = str(item.get("slug") or "").strip().lower()
            s_path = str(item.get("path") or item.get("subpath") or "").strip()
            if s_slug:
                targets.append((s_slug, {**cfg, **item}, s_path))
    else:
        default_slug = re.sub(r"[^a-z0-9._-]+", "-", (args.slug or cfg.get("slug") or repo.name).lower()).strip("-")
        targets.append((default_slug, cfg, args.subpath))

    all_slugs: list[str] = []
    for t_slug, t_cfg, t_subpath in targets:
        slugs = run_for_target(repo, t_slug, t_cfg, t_subpath, max(1, args.history), args.arch_url, token, publish, out_dir)
        all_slugs.extend(slugs)

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"published_slugs={','.join(sorted(set(all_slugs)))}\n")


if __name__ == "__main__":
    main()
