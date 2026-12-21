from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .identity import __version__, __website__
from .severity import _SEV_RANK
from .ui import iso_now

# ═══════════════════════════════════════════════════════════════
# SBOM EXPORTERS
# ═══════════════════════════════════════════════════════════════

def _spdx_ref(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9.\-]", "-", s)[:120]

def _cdx_license(lic: str) -> List[Dict[str, Any]]:
    if not lic:
        return []
    if re.match(r"^[A-Za-z0-9.\-+]+$", lic):
        return [{"license": {"id": lic}}]
    return [{"expression": lic}]

def _integrity_hash(integ: str) -> List[Dict[str, str]]:
    """Convert npm 'sha512-<b64>' / pip 'sha256:<hex>' to CycloneDX hash entries."""
    if not integ:
        return []
    import base64
    m = re.match(r"^(sha1|sha256|sha384|sha512)[-:](.+)$", integ.strip())
    if not m:
        if re.match(r"^[0-9a-f]{64}$", integ):
            return [{"alg": "SHA-256", "content": integ}]
        return []
    alg, val = m.group(1), m.group(2)
    if not re.match(r"^[0-9a-f]+$", val):
        try:
            val = base64.b64decode(val + "=" * (-len(val) % 4)).hex()
        except (ValueError, TypeError):
            return []
    return [{"alg": {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384",
                     "sha512": "SHA-512"}[alg], "content": val}]

def to_cyclonedx(rep: Dict[str, Any]) -> str:
    comps = []
    for p in rep["packages"]:
        ref = p.get("purl") or f"{p['ecosystem']}:{p['name']}@{p['version']}"
        c: Dict[str, Any] = {"type": "library", "bom-ref": ref, "name": p["name"]}
        if p.get("version"):
            c["version"] = p["version"]
        if p.get("purl"):
            c["purl"] = p["purl"]
        c["scope"] = {"dev": "optional", "optional": "optional"}.get(p.get("scope", ""), "required")
        lic = _cdx_license(p.get("license", ""))
        if lic:
            c["licenses"] = lic
        hs = _integrity_hash(p.get("integrity", ""))
        if hs:
            c["hashes"] = hs
        c["properties"] = [{"name": "osbom:ecosystem", "value": p.get("ecosystem", "")},
                           {"name": "osbom:source", "value": ", ".join(p.get("sources") or [p.get("source", "")])}]
        comps.append(c)
    vulns = []
    for h in rep.get("vulnerabilities", []):
        v: Dict[str, Any] = {
            "id": h["id"], "source": {"name": h.get("origin", "OSbom")},
            "ratings": [{"severity": h["severity"], **({"score": h["cvss"], "method": "CVSSv3"}
                                                     if h.get("cvss") else {})}],
            "description": h.get("title", ""),
            "affects": [{"ref": h.get("purl") or h["package"],
                         "versions": [{"version": h["version"], "status": "affected"}]}],
        }
        if h.get("aliases"):
            v["references"] = [{"id": a, "source": {"name": "alias"}} for a in h["aliases"]]
        if h.get("fixed"):
            v["recommendation"] = f"Upgrade {h['package']} to {h['fixed']} or later"
        if h.get("suppressed"):
            v["analysis"] = {"state": "not_affected", "detail": h["suppressed"]}
        vulns.append(v)
    doc: Dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": rep.get("serial"),
        "version": 1,
        "metadata": {
            "timestamp": rep.get("generated", iso_now()),
            "tools": [{"vendor": __website__, "name": "OSbom", "version": __version__}],
            "component": {"type": "application", "bom-ref": "root",
                          "name": Path(rep.get("root", "project")).name or "project"},
            "properties": [{"name": "osbom:lockfile", "value": l["file"]} for l in rep.get("lockfiles", [])],
        },
        "components": comps,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in comps]}],
    }
    if vulns:
        doc["vulnerabilities"] = vulns
    return json.dumps(doc, indent=2)

def to_spdx(rep: Dict[str, Any]) -> str:
    name = Path(rep.get("root", "project")).name or "project"
    pkgs = []
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
             "relatedSpdxElement": "SPDXRef-RootPackage"}]
    pkgs.append({"SPDXID": "SPDXRef-RootPackage", "name": name, "versionInfo": "",
                 "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                 "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                 "copyrightText": "NOASSERTION"})
    used: set = set()
    for p in rep["packages"]:
        sid = "SPDXRef-Package-" + _spdx_ref(f"{p['ecosystem']}-{p['name']}-{p['version']}")
        base, n = sid, 2
        while sid in used:
            sid = f"{base}-{n}"; n += 1
        used.add(sid)
        entry: Dict[str, Any] = {
            "SPDXID": sid, "name": p["name"], "versionInfo": p.get("version", ""),
            "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": p["license"] if p.get("license") and re.match(r"^[A-Za-z0-9.\-+ ()]+$", p["license"]) else "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": f"ecosystem={p.get('ecosystem')} scope={p.get('scope')} source={p.get('source')}",
        }
        if p.get("purl"):
            entry["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                      "referenceLocator": p["purl"]}]
        cs = _integrity_hash(p.get("integrity", ""))
        if cs:
            entry["checksums"] = [{"algorithm": c["alg"].replace("-", ""), "checksumValue": c["content"]}
                                  for c in cs]
        pkgs.append(entry)
        rels.append({"spdxElementId": "SPDXRef-RootPackage",
                     "relationshipType": "DEV_DEPENDENCY_OF" if p.get("scope") == "dev" else "DEPENDS_ON",
                     "relatedSpdxElement": sid})
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{name}-sbom",
        "documentNamespace": f"https://{__website__}/spdx/{_spdx_ref(name)}-{rep.get('serial','')[-36:]}",
        "creationInfo": {"created": rep.get("generated", iso_now()),
                         "creators": [f"Tool: OSbom-{__version__}", f"Organization: {__website__}"]},
        "packages": pkgs,
        "relationships": rels,
    }
    return json.dumps(doc, indent=2)

def to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    vmap: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for h in rep.get("vulnerabilities", []):
        vmap.setdefault((h["package"].lower(), h["version"]), []).append(h)
    w.writerow(["ecosystem", "name", "version", "scope", "direct", "license", "purl",
                "sources", "vulns", "max_severity", "advisory_ids"])
    for p in rep["packages"]:
        vs = vmap.get((p["name"].lower(), p["version"]), [])
        maxs = max((h["severity"] for h in vs), key=lambda s: _SEV_RANK[s], default="")
        w.writerow([p.get("ecosystem"), p["name"], p.get("version"), p.get("scope"),
                    "" if p.get("direct") is None else str(bool(p.get("direct"))).lower(),
                    p.get("license", ""), p.get("purl", ""), ";".join(p.get("sources") or []),
                    len(vs), maxs, ";".join(h["id"] for h in vs)])
    return buf.getvalue()

def _md_esc(s: Any) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")

def to_markdown(rep: Dict[str, Any]) -> str:
    L = [f"# SBOM — {_md_esc(Path(rep.get('root','')).name)}", "",
         f"- Generated: `{rep.get('generated')}` by OSbom {__version__} ({__website__})",
         f"- Root: `{_md_esc(rep.get('root'))}`",
         f"- Packages: **{len(rep['packages'])}**  ·  Lockfiles: **{len(rep.get('lockfiles', []))}**"
         f"  ·  Vulnerabilities: **{len(rep.get('vulnerabilities', []))}**", ""]
    pol = rep.get("policy")
    if pol:
        L.append(f"- Policy: fail-on `{pol['fail_on']}` → **{'PASS' if pol['passed'] else 'FAIL'}**"
                 f" ({pol['failing']} blocking, {len(pol['suppressed'])} suppressed)")
        L.append("")
    if rep.get("vulnerabilities"):
        L += ["## Vulnerabilities", "", "| Severity | Package | Version | Advisory | Fixed | Title |",
              "|---|---|---|---|---|---|"]
        for h in rep["vulnerabilities"]:
            ids = h["id"] + (f" ({', '.join(h['aliases'])})" if h.get("aliases") else "")
            L.append(f"| {h['severity'].upper()} | {_md_esc(h['package'])} | {_md_esc(h['version'])} | "
                     f"{_md_esc(ids)} | {_md_esc(h.get('fixed') or '—')} | {_md_esc(h.get('title'))} |")
        L.append("")
    L += ["## Lockfiles", "", "| File | Type | Packages | Status |", "|---|---|---|---|"]
    for l in rep.get("lockfiles", []):
        L.append(f"| {_md_esc(l['file'])} | {_md_esc(l['type'])} | {l['packages']} | "
                 f"{'error: ' + _md_esc(l['error']) if l['error'] else 'ok'} |")
    L += ["", "## Components", "", "| Ecosystem | Name | Version | Scope | License | purl |",
          "|---|---|---|---|---|---|"]
    for p in rep["packages"]:
        L.append(f"| {p.get('ecosystem')} | {_md_esc(p['name'])} | {_md_esc(p.get('version') or '—')} | "
                 f"{p.get('scope')} | {_md_esc(p.get('license') or '—')} | `{_md_esc(p.get('purl'))}` |")
    if rep.get("licenses"):
        L += ["", "## License files", "", "| File | SPDX | Confidence | Family |", "|---|---|---|---|"]
        for l in rep["licenses"]:
            L.append(f"| {_md_esc(l['file'])} | {l['spdx']} | {l['confidence']}% | {l['family']} |")
    if rep.get("hashes"):
        L += ["", "## Hash inventory (SHA-256)", "", "| File | Kind | Size | SHA-256 |", "|---|---|---|---|"]
        for h in rep["hashes"]:
            L.append(f"| {_md_esc(h['file'])} | {h['kind']} | {h['size']} | `{h['sha256']}` |")
    return "\n".join(L) + "\n"

def to_native_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, default=str)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "cyclonedx": (to_cyclonedx, ".cdx.json"),
    "spdx":      (to_spdx,      ".spdx.json"),
    "csv":       (to_csv,       ".csv"),
    "md":        (to_markdown,  ".md"),
    "json":      (to_native_json, ".osbom.json"),
}

def export(rep: Dict[str, Any], fmt: str) -> Tuple[str, str]:
    fn, ext = EXPORTERS.get(fmt, EXPORTERS["cyclonedx"])
    return fn(rep), ext

def hashes_to_text(rows: List[Dict[str, Any]]) -> str:
    """sha256sum-compatible listing."""
    return "".join(f"{r['sha256']}  {r['file']}\n" for r in rows if len(r["sha256"]) == 64)
