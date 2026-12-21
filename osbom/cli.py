from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .advisories import build_db
from .config import CONFIG, _csv_list
from .exporters import EXPORTERS, export, hashes_to_text
from .identity import __author__, __edition__, __version__, __website__
from .matching import apply_policy
from .render import render_diff, render_report, summary_text
from .sbom_diff import diff_sboms, diff_to_text, load_sbom
from .scan import license_counts, scan_project
from .severity import SEVERITIES
from .version_match import match_range, validate_range

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSbom --path .                                  scan + human report
  OSbom --path . --format cyclonedx -o sbom.cdx.json
  OSbom --path . --format spdx -o sbom.spdx.json
  OSbom --path . --advisories my-feed.json --fail-on high
  OSbom --path . --fail-on critical --allowlist 'lodash,@types/*' --ignore OSBOM-DEMO-0012
  OSbom --path requirements.txt --format md
  OSbom --diff old.cdx.json new.cdx.json
  OSbom --path . --hashes                         sha256sum-style inventory
  OSbom --check-range 2.6.0 '<2.20.0'             test a version range
  OSbom --path . --fetch-advisories https://example.org/feed.json   (opt-in network)

exit codes: 0 ok · 1 error · 2 policy failure (--fail-on)
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="OSbom", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"OSbom {__version__} — Software Bill of Materials & offline advisory matcher "
                    f"({__website__})")
    parser.add_argument("-p", "--path", metavar="DIR", help="project directory or single lockfile")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS),
                        help="SBOM output format (cyclonedx|spdx|csv|md|json)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    parser.add_argument("-a", "--advisories", metavar="FILE", action="append", default=[],
                        help="external advisory JSON (repeatable)")
    parser.add_argument("--fetch-advisories", metavar="URL", action="append", default=[],
                        help="download an advisory JSON feed (opt-in network, uses timeout)")
    parser.add_argument("--no-builtin", action="store_true", help="do not load the built-in demo DB")
    parser.add_argument("--fail-on", metavar="SEV",
                        choices=SEVERITIES + ["none"],
                        help="exit 2 if any match ≥ SEV (critical|high|medium|low|info|none)")
    parser.add_argument("--allowlist", metavar="NAMES", help="comma list of package names/globs to ignore")
    parser.add_argument("--ignore", metavar="IDS", help="comma list of advisory ids/aliases to ignore")
    parser.add_argument("--no-dev", action="store_true", help="exclude dev dependencies")
    parser.add_argument("--all-files", action="store_true",
                        help="parse manifests too even when a lockfile exists")
    parser.add_argument("--depth", type=int, help="max directory depth")
    parser.add_argument("--exclude", metavar="DIRS", help="comma list of directory names to skip")
    parser.add_argument("--hashes", action="store_true", help="print sha256 inventory")
    parser.add_argument("--licenses", action="store_true", help="print licence hints")
    parser.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="diff two SBOM JSON files")
    parser.add_argument("--check-range", nargs=2, metavar=("VERSION", "RANGE"),
                        help="test whether VERSION satisfies RANGE")
    parser.add_argument("--list-advisories", action="store_true", help="print loaded advisory rows")
    parser.add_argument("--timeout", type=float, help="fetch timeout in seconds")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary only")
    parser.add_argument("--version", action="version",
                        version=f"OSbom {__version__} — {__edition__} ({__author__}, {__website__})")
    return parser

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 300:
            parser.error("--timeout must be between 0.5 and 300")
        CONFIG["fetch_timeout"] = args.timeout
    if args.depth is not None:
        CONFIG["max_depth"] = max(0, min(64, args.depth))
    if args.exclude is not None:
        CONFIG["exclude_dirs"] = args.exclude
    for f in args.advisories:
        if not Path(f).expanduser().is_file():
            print(f"[ERROR] advisory file not found: {f}", file=sys.stderr)
            return 1

    # ── range tester ──
    if args.check_range:
        v, spec = args.check_range
        e = validate_range(spec)
        if e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        hit = match_range(v, spec)
        print(f"{v} {'satisfies' if hit else 'does not satisfy'} {spec}")
        return 0 if hit else 3

    # ── diff ──
    if args.diff:
        old, fa = load_sbom(args.diff[0])
        new, fb = load_sbom(args.diff[1])
        if old is None or new is None:
            print(f"[ERROR] {fa if old is None else fb}", file=sys.stderr); return 1
        d = diff_sboms(old, new)
        if args.format == "json":
            return _emit(json.dumps(d, indent=2), args.output)
        if args.output:
            return _emit(diff_to_text(d), args.output)
        render_diff(d)
        return 0

    use_builtin = False if args.no_builtin else None
    need_db = bool(args.list_advisories or args.path)
    db = build_db(args.advisories, args.fetch_advisories, use_builtin, quiet=True) if need_db else None
    if db is not None:
        for pr in db.problems[:20]:
            print(f"[warn] advisory: {pr}", file=sys.stderr)

    if args.list_advisories:
        if args.format == "json":
            return _emit(json.dumps(db.rows, indent=2), args.output)
        lines = [f"{r['id']:<20} {r.get('ecosystem') or '*':<9} {r['package']:<32} "
                 f"{r['severity']:<9} {r['affected']}" for r in db.rows]
        return _emit("\n".join(lines) + f"\n{len(db)} rows\n", args.output)

    if not args.path:
        parser.print_help()
        return 0

    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"[ERROR] path not found: {target}", file=sys.stderr)
        return 1

    rep = scan_project(str(target), db=db, include_dev=not args.no_dev if args.no_dev else None,
                       all_files=args.all_files, live=False)
    for e in rep["errors"]:
        print(f"[warn] {e['file']}: {e['error']}", file=sys.stderr)
    # the CLI gate is opt-in: without --fail-on a scan is informational (exit 0)
    fail_on = args.fail_on or "none"
    allow = _csv_list(args.allowlist) if args.allowlist is not None else _csv_list(CONFIG.get("allowlist", ""))
    ign = _csv_list(args.ignore) if args.ignore is not None else _csv_list(CONFIG.get("ignore_ids", ""))
    pol = apply_policy(rep["vulnerabilities"], fail_on, allow, ign, not args.no_dev)
    rep["policy"] = pol

    if args.hashes:
        rc = _emit(hashes_to_text(rep["hashes"]), args.output)
        return rc or pol["exit_code"]
    if args.licenses:
        lines = [f"{l['spdx']:<16} {l['confidence']:>3}%  {l['family']:<16} {l['file']}" for l in rep["licenses"]]
        lines += [f"{k:<30} {n}" for k, n in license_counts(rep["packages"]).items()]
        rc = _emit("\n".join(lines) + "\n", args.output)
        return rc or pol["exit_code"]

    if args.format or args.output:
        fmt = args.format or str(CONFIG.get("default_format", "cyclonedx"))
        data, _ = export(rep, fmt)
        rc = _emit(data, args.output)
        if args.output or not args.quiet:
            # human-readable verdict always goes to stderr so stdout stays a clean document
            sys.stderr.write(summary_text(rep))
        if rc:
            return rc
    elif args.quiet:
        sys.stdout.write(summary_text(rep))
    else:
        render_report(rep, show_packages=True)

    if pol["exit_code"]:
        print(f"[FAIL] {pol['failing']} finding(s) at or above '{pol['fail_on']}'", file=sys.stderr)
    return pol["exit_code"]
