from __future__ import annotations

from typing import Any, Dict, List

from .colours import C, color
from .identity import __version__
from .licenses import license_family
from .lockfiles import LOCKFILES
from .scan import eco_counts, license_counts
from .severity import SEVERITIES, _SEV_COLOR, sev_label
from .ui import err, hint, human_size, info, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def render_lockfiles(rep: Dict[str, Any]) -> None:
    section(f"Lockfiles ({len(rep['lockfiles'])})")
    if not rep["lockfiles"]:
        warn("No supported lockfiles found.")
        hint("Supported: " + ", ".join(e[0] for e in LOCKFILES))
        return
    rows = []
    for l in rep["lockfiles"]:
        st = color("error", C.RED) if l["error"] else color("ok", C.GREEN)
        rows.append([l["file"], l["type"], l["ecosystem"], str(l["packages"]), st])
    table(["File", "Type", "Eco", "Pkgs", "Status"], rows, max_col=52)
    for e in rep["errors"]:
        err(f"{e['file']}: {e['error']}")
    if rep.get("skipped"):
        info(f"Skipped (covered by a lockfile): {', '.join(rep['skipped'][:8])}"
             + (" …" if len(rep["skipped"]) > 8 else ""))

def render_packages(pkgs: List[Dict[str, Any]], limit: int = 60) -> None:
    section(f"Components ({len(pkgs)})")
    if not pkgs:
        info("No packages.")
        return
    rows = []
    for p in pkgs[:limit]:
        ver = p.get("version") or color("unpinned", C.ORANGE)
        rows.append([p.get("ecosystem", ""), p["name"], ver, p.get("scope", ""),
                     p.get("license") or color("—", C.DIM)])
    table(["Eco", "Name", "Version", "Scope", "License"], rows, max_col=40)
    if len(pkgs) > limit:
        hint(f"… {len(pkgs) - limit} more (export to see all)")
    unpinned = sum(1 for p in pkgs if not p.get("version"))
    if unpinned:
        warn(f"{unpinned} package(s) are unpinned — they cannot be matched against advisories.")

def render_vulns(hits: List[Dict[str, Any]], title: str = "Advisory matches") -> None:
    section(f"{title} ({len(hits)})")
    if not hits:
        ok("No known-vulnerable versions matched.")
        return
    for h in hits:
        alias = f" ({', '.join(h['aliases'])})" if h.get("aliases") else ""
        print(f"  │ {sev_label(h['severity'])} {color(h['package'], C.WHITE + C.BOLD)} "
              f"{color(h['version'], C.CYAN)}  {color(h['id'] + alias, C.MAGENTA)}")
        print(f"  │      {color(h.get('title') or '(no title)', C.DIM)}")
        fx = f"fix: {h['fixed']}" if h.get("fixed") else "no fixed version listed"
        extra = f"  ·  suppressed: {h['suppressed']}" if h.get("suppressed") else ""
        print(f"  │      {color('affected ' + h['affected'], C.DIM)}  ·  {color(fx, C.GREEN)}"
              f"  ·  {color(h.get('source', ''), C.DIM)}{color(extra, C.ORANGE)}")
    if any(h.get("demo") for h in hits):
        hint("Rows tagged OSBOM-DEMO come from the built-in demo DB — confirm with an authoritative feed.")

def render_counts(counts: Dict[str, int]) -> None:
    parts = []
    for s in SEVERITIES:
        n = counts.get(s, 0)
        parts.append(color(f"{s}:{n}", _SEV_COLOR[s] if n else C.DIM))
    print("  │ " + "  ".join(parts))

def render_policy(pol: Dict[str, Any]) -> None:
    section("Policy gate")
    render_counts(pol["counts"])
    if pol["suppressed"]:
        info(f"{len(pol['suppressed'])} match(es) suppressed by allowlist / ignore list / scope.")
    if pol["fail_on"] == "none":
        info("fail-on = none → informational only.")
    elif pol["passed"]:
        ok(f"PASS — no active findings at or above '{pol['fail_on']}'.")
    else:
        err(f"FAIL — {pol['failing']} finding(s) at or above '{pol['fail_on']}'.")

def render_licenses(rep: Dict[str, Any]) -> None:
    section(f"License files ({len(rep.get('licenses', []))})")
    if rep.get("licenses"):
        rows = []
        for l in rep["licenses"]:
            fam = l["family"]
            fc = {"strong-copyleft": C.RED, "weak-copyleft": C.ORANGE, "permissive": C.GREEN}.get(fam, C.DIM)
            rows.append([l["file"], l["spdx"], f"{l['confidence']}%", color(fam, fc)])
        table(["File", "SPDX", "Conf", "Family"], rows, max_col=50)
    else:
        info("No LICENSE / COPYING files found in tree.")
    lc = license_counts(rep["packages"])
    if rep["packages"]:
        section("Package licences (from lockfile metadata / adjacent files)")
        for k, n in list(lc.items())[:15]:
            fam = license_family(k) if k != "unknown" else "unknown"
            fc = {"strong-copyleft": C.RED, "weak-copyleft": C.ORANGE, "permissive": C.GREEN}.get(fam, C.DIM)
            print(f"  │ {k[:30]:<30} {color(str(n).rjust(5), C.CYAN)}  {color(fam, fc)}")
        strong = [p for p in rep["packages"] if license_family(p.get("license", "")) == "strong-copyleft"]
        if strong:
            warn(f"{len(strong)} package(s) under strong copyleft: "
                 + ", ".join(p["name"] for p in strong[:6]))

def render_hashes(rows: List[Dict[str, Any]]) -> None:
    section(f"SHA-256 inventory ({len(rows)})")
    if not rows:
        info("Nothing to hash.")
        return
    table(["File", "Kind", "Size", "SHA-256"],
          [[r["file"], r["kind"], human_size(r["size"]), r["sha256"]] for r in rows], max_col=66)

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    pk = rep["packages"]
    ec = eco_counts(pk)
    print(f"  │ Root        : {color(rep['root'], C.CYAN)}")
    print(f"  │ Lockfiles   : {color(len(rep['lockfiles']), C.CYAN)}   "
          f"Errors: {color(len(rep['errors']), C.RED if rep['errors'] else C.DIM)}")
    print(f"  │ Components  : {color(len(pk), C.CYAN)}   "
          + "  ".join(f"{k}:{v}" for k, v in ec.items()))
    print(f"  │ Direct      : {sum(1 for p in pk if p.get('direct'))}   "
          f"Dev: {sum(1 for p in pk if p.get('scope') == 'dev')}   "
          f"Unpinned: {sum(1 for p in pk if not p.get('version'))}")
    if rep.get("db"):
        print(f"  │ Advisory DB : {rep['db']['rows']} rows from "
              + ", ".join(f"{s['name']} ({s['rows']})" for s in rep["db"]["sources"]))
        for pr in rep["db"].get("problems", [])[:5]:
            warn(f"advisory: {pr}")
    print(f"  │ Matches     : {color(len(rep.get('vulnerabilities', [])), C.RED if rep.get('vulnerabilities') else C.GREEN)}")
    print(f"  │ Elapsed     : {rep.get('elapsed', 0)} s")

def summary_text(rep: Dict[str, Any]) -> str:
    """Short plain-text summary for clipboard / terminal."""
    pol = rep.get("policy") or {}
    L = [f"OSbom {__version__} — {rep['root']}",
         f"Generated {rep.get('generated')}",
         f"Lockfiles: {len(rep['lockfiles'])}  Components: {len(rep['packages'])}  "
         f"Vulnerable matches: {len(rep.get('vulnerabilities', []))}"]
    ec = eco_counts(rep["packages"])
    if ec:
        L.append("Ecosystems: " + ", ".join(f"{k}={v}" for k, v in ec.items()))
    if pol:
        L.append(f"Policy fail-on={pol['fail_on']}: {'PASS' if pol['passed'] else 'FAIL'} "
                 + " ".join(f"{s}={pol['counts'][s]}" for s in SEVERITIES))
    for h in rep.get("vulnerabilities", [])[:25]:
        L.append(f"  [{h['severity'].upper()}] {h['package']}@{h['version']} {h['id']}"
                 + (f" ({', '.join(h['aliases'])})" if h.get("aliases") else "")
                 + (f" → fix {h['fixed']}" if h.get("fixed") else ""))
    if len(rep.get("vulnerabilities", [])) > 25:
        L.append(f"  … {len(rep['vulnerabilities']) - 25} more")
    return "\n".join(L) + "\n"

def render_report(rep: Dict[str, Any], show_packages: bool = True) -> None:
    print_header(f"OSbom — {rep['root']}")
    render_lockfiles(rep)
    if show_packages:
        render_packages(rep["packages"])
    if "vulnerabilities" in rep and rep.get("db"):
        render_vulns(rep.get("policy", {}).get("active", rep["vulnerabilities"]))
        sup = rep.get("policy", {}).get("suppressed", [])
        if sup:
            render_vulns(sup, "Suppressed matches")
    if rep.get("policy"):
        render_policy(rep["policy"])
    render_summary(rep)

def render_diff(d: Dict[str, Any]) -> None:
    section(f"Added ({len(d['added'])})")
    for x in d["added"]:
        print(f"  │ {color('+', C.GREEN)} {x['ecosystem']}:{color(x['name'], C.WHITE)} {color(x['version'], C.CYAN)}")
    section(f"Removed ({len(d['removed'])})")
    for x in d["removed"]:
        print(f"  │ {color('-', C.RED)} {x['ecosystem']}:{color(x['name'], C.WHITE)} {color(x['version'], C.DIM)}")
    section(f"Updated ({len(d['updated'])})")
    for x in d["updated"]:
        dc = {"upgrade": C.GREEN, "downgrade": C.RED}.get(x["direction"], C.ORANGE)
        print(f"  │ {color('~', dc)} {x['ecosystem']}:{color(x['name'], C.WHITE)} "
              f"{x['from']} → {color(x['to'], C.CYAN)}  {color(x['direction'], dc)}")
    print()
    info(f"old {d['old_count']} → new {d['new_count']} packages · unchanged {d['unchanged']}")
    downs = [x for x in d["updated"] if x["direction"] == "downgrade"]
    if downs:
        warn(f"{len(downs)} downgrade(s) — review for reintroduced vulnerabilities.")
