from __future__ import annotations

import json
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from .advisories import AdvisoryDB, build_db, fetch_advisories, load_advisory_file
from .colours import C, color, pause
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _csv_list, save_config
from .discovery import discover
from .exporters import EXPORTERS, hashes_to_text
from .hashes import hash_inventory, sha256_file
from .identity import __author__, __edition__, __version__, __website__
from .lockfiles import LOCKFILES, lockfile_kind, parse_lockfile
from .matching import apply_policy
from .pkgmodel import ECOSYSTEMS, dedupe_packages
from .render import render_diff, render_hashes, render_licenses, render_packages, render_policy, render_report, render_summary, render_vulns, summary_text
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .sbom_diff import diff_sboms, diff_to_text, load_sbom
from .scan import scan_project
from .severity import SEVERITIES, _SEV_COLOR
from .ui import _clean_path, ask, confirm, err, hint, info, iso_now, menu_choice, ok, print_header, section, table, warn, wrap_print
from .version_match import match_range, validate_range, vcmp

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None, "db": None}

def _ask_path(prompt: str = "Project directory or lockfile", must_exist: bool = True) -> Optional[Path]:
    last = _LAST["report"]["root"] if _LAST.get("report") else str(Path.cwd())
    raw = _clean_path(ask(prompt, last))
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if must_exist and not p.exists():
        err(f"Path not found: {p}"); return None
    return p

def _get_db(refresh: bool = False) -> AdvisoryDB:
    if _LAST.get("db") is None or refresh:
        _LAST["db"] = build_db(quiet=True)
    return _LAST["db"]

def _policy_for(rep: Dict[str, Any], fail_on: Optional[str] = None) -> Dict[str, Any]:
    pol = apply_policy(rep.get("vulnerabilities", []),
                       fail_on if fail_on is not None else str(CONFIG.get("fail_on", "high")),
                       _csv_list(CONFIG.get("allowlist", "")), _csv_list(CONFIG.get("ignore_ids", "")),
                       bool(CONFIG.get("include_dev", True)))
    rep["policy"] = pol
    return pol

def _run_scan(p: Path, with_db: bool = True) -> Dict[str, Any]:
    info(f"Scanning {p} …")
    rep = scan_project(str(p), db=_get_db() if with_db else None, live=sys.stdout.isatty())
    if with_db:
        _policy_for(rep)
    _LAST["report"] = rep
    return rep

def module_scan() -> None:
    print_header("Full Scan — SBOM + Advisory Matching")
    p = _ask_path()
    if not p:
        return
    rep = _run_scan(p)
    render_report(rep)
    offer_export(rep)
    offer_clipboard(summary_text(rep))

def module_parse_one() -> None:
    print_header("Parse a Single Lockfile")
    p = _ask_path("Lockfile path")
    if not p:
        return
    if p.is_dir():
        err("That is a directory — use Full Scan for trees."); return
    kind = lockfile_kind(p)
    if not kind:
        err(f"Unsupported file: {p.name}")
        hint("Supported: " + ", ".join(e[0] for e in LOCKFILES)); return
    pkgs, e = parse_lockfile(p, p.name)
    if e:
        err(e); return
    ok(f"{kind[3]} → {len(pkgs)} entries ({len(dedupe_packages(pkgs))} unique)")
    render_packages(dedupe_packages(pkgs), limit=200)
    digest = sha256_file(p)
    if digest:
        info(f"sha256 {digest}")
    rep = {"root": str(p.parent.resolve()), "generated": iso_now(), "serial": f"urn:uuid:{uuid.uuid4()}",
           "lockfiles": [{"file": p.name, "type": kind[3], "ecosystem": kind[2],
                          "packages": len(pkgs), "error": ""}],
           "packages": dedupe_packages(pkgs), "licenses": [], "errors": [], "skipped": [],
           "hashes": [{"file": p.name, "kind": "lockfile", "size": p.stat().st_size,
                       "sha256": digest or ""}], "vulnerabilities": []}
    offer_export(rep)

def module_vulns() -> None:
    print_header("Vulnerability Check (offline)")
    p = _ask_path()
    if not p:
        return
    rep = _run_scan(p)
    render_vulns(rep["policy"]["active"])
    if rep["policy"]["suppressed"]:
        render_vulns(rep["policy"]["suppressed"], "Suppressed matches")
    render_policy(rep["policy"])
    if rep["vulnerabilities"]:
        section("Upgrade plan")
        plan: Dict[str, str] = {}
        for h in rep["policy"]["active"]:
            k = f"{h['ecosystem']}:{h['package']}@{h['version']}"
            if h.get("fixed") and (k not in plan or vcmp(h["fixed"], plan[k]) > 0):
                plan[k] = h["fixed"]
        for k, v in plan.items():
            print(f"  │ {color(k, C.WHITE)} → {color(v, C.GREEN)}")
        if not plan:
            info("No fixed versions listed in matching advisories.")
    offer_export(rep)
    offer_clipboard(summary_text(rep))

def module_export() -> None:
    print_header("Export SBOM")
    rep = _LAST.get("report")
    if rep and confirm(f"Use last scan ({rep['root']})?", True):
        pass
    else:
        p = _ask_path()
        if not p:
            return
        rep = _run_scan(p)
        render_summary(rep)
    offer_export(rep)

def module_licenses() -> None:
    print_header("License Hints")
    p = _ask_path()
    if not p:
        return
    rep = scan_project(str(p), db=None)
    _LAST["report"] = rep
    render_licenses(rep)
    if rep["licenses"] or rep["packages"]:
        txt = "file,spdx,confidence,family\n" + "".join(
            f"{l['file']},{l['spdx']},{l['confidence']},{l['family']}\n" for l in rep["licenses"])
        offer_save(txt, f"osbom-licenses-{_safe_name(p.name)}.csv")

def module_hashes() -> None:
    print_header("SHA-256 Hash Inventory")
    p = _ask_path()
    if not p:
        return
    root = p if p.is_dir() else p.parent
    found = discover(p)
    rows = hash_inventory(found["lockfiles"], root, "lockfile")
    if CONFIG.get("hash_artifacts", True):
        rows += hash_inventory(found["artifacts"], root, "artifact")
    rows += hash_inventory(found["licenses"], root, "license")
    render_hashes(rows)
    if rows:
        offer_save(hashes_to_text(rows), f"osbom-{_safe_name(root.name)}.sha256")
        offer_clipboard(hashes_to_text(rows))

def module_verify_hashes() -> None:
    print_header("Verify Hash Manifest")
    m = _ask_path("sha256 manifest file")
    if not m or m.is_dir():
        return
    base = _ask_path("Base directory", must_exist=True) or m.parent
    try:
        lines = m.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        err(str(e)); return
    good = bad = miss = 0
    for ln in lines:
        mm = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln.strip())
        if not mm:
            continue
        f = base / mm.group(2)
        d = sha256_file(f, max_mb=4096) if f.exists() else None
        if d is None:
            miss += 1; warn(f"missing  {mm.group(2)}")
        elif d.lower() == mm.group(1).lower():
            good += 1; ok(f"match    {mm.group(2)}")
        else:
            bad += 1; err(f"MISMATCH {mm.group(2)}")
    print()
    info(f"{good} ok · {bad} mismatched · {miss} missing")

def module_diff() -> None:
    print_header("SBOM Diff")
    hint("Accepts CycloneDX, SPDX or OSbom-native JSON exports.")
    a = _ask_path("Old SBOM JSON")
    if not a:
        return
    b = _ask_path("New SBOM JSON")
    if not b:
        return
    old, fa = load_sbom(str(a))
    new, fb = load_sbom(str(b))
    if old is None:
        err(fa); return
    if new is None:
        err(fb); return
    info(f"old: {fa} ({len(old)}) · new: {fb} ({len(new)})")
    d = diff_sboms(old, new)
    render_diff(d)
    offer_save(diff_to_text(d), f"osbom-diff-{datetime.now():%Y%m%d-%H%M%S}.txt")

def _advisory_template() -> str:
    return json.dumps({"advisories": [
        {"id": "MY-2026-0001", "ecosystem": "pypi", "package": "requests",
         "affected": "<2.20.0", "fixed": "2.20.0", "severity": "high",
         "title": "Example internal advisory", "aliases": ["CVE-2018-18074"]},
        {"id": "MY-2026-0002", "ecosystem": "npm", "package": "lodash",
         "affected": ">=4.0.0,<4.17.21 || =3.10.1", "severity": "critical", "cvss": 9.1,
         "title": "Example with OR clauses"}]}, indent=2)

def module_advisories() -> None:
    while True:
        print_header("Advisory Database")
        db = _get_db()
        info(f"{len(db)} rows · sources: " + ", ".join(f"{n} ({c})" for n, c in db.sources))
        ch = menu_choice({"1": "Search advisories", "2": "Load external JSON file",
                          "3": "Fetch feed from URL (network, opt-in)", "4": "Validate a JSON file",
                          "5": "Save template JSON", "6": "List all rows", "7": "Reload from settings",
                          "B": "Back"})
        if ch in (None, "B"):
            return
        if ch == "1":
            q = ask("Package name / id / alias contains").lower()
            rows = [r for r in db.rows if q in r["package"].lower() or q in r["id"].lower()
                    or any(q in str(a).lower() for a in r.get("aliases", []))]
            table(["ID", "Eco", "Package", "Affected", "Sev", "Fixed"],
                  [[r["id"], r.get("ecosystem") or "*", r["package"], r["affected"],
                    color(r["severity"], _SEV_COLOR[r["severity"]]), r.get("fixed") or "—"] for r in rows],
                  max_col=36)
        elif ch == "2":
            f = _ask_path("Advisory JSON file")
            if f:
                rows, probs = load_advisory_file(str(f))
                db.add(rows, f.name, probs)
                ok(f"Loaded {len(rows)} rows from {f.name}")
                for pr in probs[:10]:
                    warn(pr)
                if rows and confirm("Remember this file in settings?", False):
                    CONFIG["advisories_file"] = str(f.resolve()); save_config(CONFIG)
        elif ch == "3":
            url = ask("Feed URL (https://…)")
            if url and confirm(f"Fetch {url} over the network?", False):
                rows, probs = fetch_advisories(url)
                db.add(rows, url, probs)
                (ok if rows else warn)(f"{len(rows)} rows imported")
                for pr in probs[:10]:
                    warn(pr)
        elif ch == "4":
            f = _ask_path("Advisory JSON file")
            if f:
                rows, probs = load_advisory_file(str(f))
                ok(f"{len(rows)} valid rows") if rows else err("No valid rows.")
                for pr in probs[:20]:
                    warn(pr)
        elif ch == "5":
            offer_save(_advisory_template(), "osbom-advisories-template.json", ask_first=False)
        elif ch == "6":
            table(["ID", "Eco", "Package", "Affected", "Sev"],
                  [[r["id"], r.get("ecosystem") or "*", r["package"], r["affected"],
                    color(r["severity"], _SEV_COLOR[r["severity"]])] for r in db.rows], max_col=36)
        elif ch == "7":
            _get_db(refresh=True); ok("Advisory DB reloaded.")
        pause()

def module_policy() -> None:
    print_header("Policy Gate")
    rep = _LAST.get("report")
    if not rep or not rep.get("db") or not confirm(f"Use last scan ({rep['root']})?", True):
        p = _ask_path()
        if not p:
            return
        rep = _run_scan(p)
    fo = ask("Fail on severity (critical/high/medium/low/info/none)", str(CONFIG.get("fail_on", "high"))).lower()
    if fo not in SEVERITIES + ["none"]:
        warn("Unknown severity — using 'high'."); fo = "high"
    al = ask("Allowlist (comma, globs ok)", str(CONFIG.get("allowlist", "")))
    ig = ask("Ignore advisory ids (comma)", str(CONFIG.get("ignore_ids", "")))
    pol = apply_policy(rep["vulnerabilities"], fo, _csv_list(al), _csv_list(ig),
                       bool(CONFIG.get("include_dev", True)))
    rep["policy"] = pol
    render_vulns(pol["active"], "Active findings")
    render_policy(pol)
    info(f"CLI equivalent: OSbom --path '{rep['root']}' --fail-on {fo}"
         + (f" --allowlist '{al}'" if al else "") + (f" --ignore '{ig}'" if ig else ""))
    info(f"Exit code would be {pol['exit_code']}")
    if confirm("Save these as default policy settings?", False):
        CONFIG.update({"fail_on": fo, "allowlist": al, "ignore_ids": ig})
        if save_config(CONFIG):
            ok("Policy saved.")

def module_range_tester() -> None:
    print_header("Version Range Tester")
    hint("Operators: = == != < <= > >= ~= ^ ~ * — AND with ',' / space, OR with '||'")
    while True:
        v = ask("Version (blank to stop)")
        if not v:
            return
        spec = ask("Range")
        e = validate_range(spec)
        if e:
            err(e); continue
        hit = match_range(v, spec)
        (ok if hit else info)(f"{v} {'IS' if hit else 'is NOT'} in '{spec}'")

def module_formats() -> None:
    print_header("Supported Inputs & Outputs")
    section("Lockfiles / manifests")
    table(["Pattern", "Type", "Ecosystem", "Priority"],
          [[e[0], e[3], ECOSYSTEMS[e[2]][0], str(e[4])] for e in LOCKFILES])
    section("Exports")
    for k, (_, ext) in EXPORTERS.items():
        print(f"  │ {k:<10} {color(ext, C.CYAN)}")
    section("Advisory JSON")
    wrap_print("Array or {\"advisories\": [...]} of rows with package, affected (range), "
               "optional ecosystem, id, severity, cvss, fixed, title, aliases. A light OSV "
               "subset (affected[].ranges[].events) is also accepted.")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); _LAST["db"] = None; ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 300:
                        raise ValueError("must be 1–300")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 0 <= nv <= 4096:
                        raise ValueError("must be 0–4096")
                else:
                    nv = v
                    if k == "fail_on" and nv.lower() not in SEVERITIES + ["none"]:
                        raise ValueError("use critical/high/medium/low/info/none")
                    if k == "default_format" and nv not in EXPORTERS:
                        raise ValueError("use " + "/".join(EXPORTERS))
                    if k == "advisories_file" and nv and not Path(nv).expanduser().is_file():
                        raise ValueError("file not found")
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if k in ("builtin_db", "advisories_file"):
            _LAST["db"] = None
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSbom")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("What it does")
    wrap_print("Builds a Software Bill of Materials from lockfiles, matches every pinned "
               "package against an offline advisory database (built-in demo rows + your own "
               "JSON), records SHA-256 hashes, hints licences and gates CI builds by severity.")
    section("Exit codes (CLI)")
    print("  │ 0 ok · 1 error · 2 policy failure (--fail-on)")
    print()
    hint("The built-in database is demonstration data — load an authoritative feed for real audits.")
    hint("No network access happens unless you pass --fetch-advisories URL.")
