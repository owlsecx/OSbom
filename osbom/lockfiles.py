from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .pkgmodel import make_package

# ═══════════════════════════════════════════════════════════════
# LOCKFILE PARSERS
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    pass

try:
    import tomllib as _tomllib  # Python 3.11+
except ImportError:
    _tomllib = None  # type: ignore[assignment]

def _toml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return ""
    if v[0] in "\"'":
        q = v[0]
        end = v.find(q, 1)
        while end > 0 and q == '"' and v[end - 1] == "\\":
            end = v.find(q, end + 1)
        return v[1:end] if end > 0 else v[1:]
    if v.startswith("["):
        inner = v[1:v.rfind("]")] if "]" in v else v[1:]
        items = re.findall(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'', inner)
        return [a or b for a, b in items]
    if v.lower() in ("true", "false"):
        return v.lower() == "true"
    v = v.split("#", 1)[0].strip()
    try:
        return int(v)
    except ValueError:
        return v

def toml_packages(text: str) -> List[Dict[str, Any]]:
    """Return the [[package]] array of a lock file (poetry.lock / Cargo.lock)."""
    if _tomllib is not None:
        try:
            data = _tomllib.loads(text)
            pk = data.get("package", [])
            if isinstance(pk, list):
                return [p for p in pk if isinstance(p, dict)]
        except Exception:
            pass
    # Fallback line-based reader good enough for lockfiles
    out: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    in_sub = False
    pending_key: Optional[str] = None
    pending_val = ""
    for raw in text.splitlines():
        line = raw.strip()
        if pending_key is not None:
            pending_val += " " + line
            if "]" in line:
                if cur is not None and not in_sub:
                    cur[pending_key] = _toml_scalar(pending_val)
                pending_key = None
            continue
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            cur = {}
            out.append(cur)
            in_sub = False
            continue
        if line.startswith("["):
            in_sub = cur is not None and line.startswith("[package.")
            if not line.startswith("[package."):
                cur = None
            continue
        if cur is None or in_sub or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().strip('"')
        v = v.strip()
        if v.startswith("[") and "]" not in v:
            pending_key, pending_val = k, v
            continue
        cur[k] = _toml_scalar(v)
    return out

# ── Python ────────────────────────────────────────────────────

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*"
    r"((?:===|==|~=|!=|<=|>=|<|>)\s*[^;#\s,]+(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[^;#\s,]+)*)?"
    r"\s*(;[^#]*)?")

def parse_requirements(text: str, source: str, _depth: int = 0,
                       base: Optional[Path] = None) -> List[Dict[str, Any]]:
    pkgs: List[Dict[str, Any]] = []
    # join backslash continuations
    text = re.sub(r"\\\r?\n", " ", text)
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            ref = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
            if base is not None and ref and _depth < 4:
                p = (base / ref)
                try:
                    if p.is_file():
                        pkgs.extend(parse_requirements(
                            p.read_text(encoding="utf-8", errors="replace"),
                            str(p), _depth + 1, p.parent))
                except OSError:
                    pass
            continue
        if line.startswith("-"):
            continue                                   # -i, --hash-only lines, -e etc.
        if "://" in line or line.startswith((".", "/")):
            m = re.search(r"#egg=([A-Za-z0-9._\-]+)", raw)
            if m:
                pkgs.append(make_package(m.group(1), "", "pypi", source, extra={"url": line}))
            continue
        line = re.sub(r"\s--hash[= ]\S+", "", line)
        m = _REQ_LINE.match(line)
        if not m:
            continue
        name, spec = m.group(1), (m.group(3) or "").replace(" ", "")
        version = ""
        pin = re.match(r"^===?([^,]+)$", spec)
        if pin:
            version = pin.group(1)
        pkgs.append(make_package(name, version, "pypi", source, direct=True,
                                 extra={"spec": spec} if spec and not pin else None))
    return pkgs

def parse_pipfile_lock(text: str, source: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ParseError(f"invalid JSON: {e}")
    pkgs: List[Dict[str, Any]] = []
    for section_name, scope in (("default", "required"), ("develop", "dev")):
        sec = data.get(section_name) or {}
        if not isinstance(sec, dict):
            continue
        for name, meta in sec.items():
            ver = ""
            if isinstance(meta, dict):
                ver = str(meta.get("version", "")).lstrip("=")
                hashes = meta.get("hashes") or []
            else:
                hashes = []
            pkgs.append(make_package(name, ver, "pypi", source, scope=scope,
                                     integrity=hashes[0] if hashes else ""))
    return pkgs

def parse_poetry_lock(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs = []
    for p in toml_packages(text):
        cat = str(p.get("category", "main"))
        groups = p.get("groups") or []
        scope = "dev" if cat == "dev" or (groups and "main" not in groups) else "required"
        pkgs.append(make_package(p.get("name", ""), str(p.get("version", "")), "pypi",
                                 source, scope=scope))
    return pkgs

def parse_pyproject(text: str, source: str) -> List[Dict[str, Any]]:
    """Best effort: PEP 621 dependencies = [...] list (no lock, ranges only)."""
    pkgs: List[Dict[str, Any]] = []
    m = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.S | re.M)
    if not m:
        return pkgs
    for item in re.findall(r'"([^"]+)"|\'([^\']+)\'', m.group(1)):
        req = item[0] or item[1]
        pkgs.extend(parse_requirements(req, source))
    return pkgs

# ── JavaScript ────────────────────────────────────────────────

def _npm_name_from_path(path: str) -> str:
    idx = path.rfind("node_modules/")
    return path[idx + len("node_modules/"):] if idx >= 0 else path

def parse_package_lock(text: str, source: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ParseError(f"invalid JSON: {e}")
    if not isinstance(data, dict):
        raise ParseError("unexpected structure")
    pkgs: List[Dict[str, Any]] = []
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        root = packages.get("", {}) or {}
        direct = set((root.get("dependencies") or {}).keys()) | \
                 set((root.get("devDependencies") or {}).keys())
        for path, meta in packages.items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or _npm_name_from_path(path)
            lic = meta.get("license", "")
            if isinstance(lic, dict):
                lic = lic.get("type", "")
            pkgs.append(make_package(
                name, str(meta.get("version", "")), "npm", source,
                scope="dev" if meta.get("dev") else ("optional" if meta.get("optional") else "required"),
                license_=str(lic or ""), direct=name in direct and path.count("node_modules/") == 1,
                integrity=str(meta.get("integrity", ""))))
        return pkgs

    def walk(deps: Dict[str, Any], depth: int) -> None:
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            pkgs.append(make_package(name, str(meta.get("version", "")), "npm", source,
                                     scope="dev" if meta.get("dev") else "required",
                                     direct=depth == 0, integrity=str(meta.get("integrity", ""))))
            if depth < 64 and isinstance(meta.get("dependencies"), dict):
                walk(meta["dependencies"], depth + 1)
    walk(data.get("dependencies") or {}, 0)
    return pkgs

def _yarn_name(spec: str) -> str:
    spec = spec.strip().strip('"')
    if spec.startswith("@"):
        at = spec.find("@", 1)
        return spec[:at] if at > 0 else spec
    return spec.split("@", 1)[0]

def parse_yarn_lock(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs: List[Dict[str, Any]] = []
    cur_names: List[str] = []
    cur_ver = ""
    cur_int = ""

    def flush() -> None:
        if cur_names and cur_ver:
            seen_names = set()
            for n in cur_names:
                if n and n not in seen_names:
                    seen_names.add(n)
                    pkgs.append(make_package(n, cur_ver, "npm", source, integrity=cur_int))

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" ") and raw.rstrip().endswith(":"):
            flush()
            header = raw.rstrip()[:-1]
            if header.strip('"') == "__metadata":
                cur_names, cur_ver, cur_int = [], "", ""
                continue
            specs = [s.strip() for s in header.split(",")]
            cur_names = [_yarn_name(s) for s in specs]
            # berry: "name@npm:^1.0.0"
            cur_names = [n[:-4] if n.endswith("@npm") else n for n in cur_names]
            cur_ver, cur_int = "", ""
            continue
        s = raw.strip()
        m = re.match(r'^version:?\s+"?([^"\s]+)"?', s)
        if m and raw.startswith("  ") and not raw.startswith("    "):
            cur_ver = m.group(1)
            continue
        m = re.match(r'^(?:integrity|checksum):?\s+"?([^"\s]+)"?', s)
        if m and raw.startswith("  ") and not raw.startswith("    "):
            cur_int = m.group(1)
    flush()
    return pkgs

def parse_pnpm_lock(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs: List[Dict[str, Any]] = []
    in_pk = False
    for raw in text.splitlines():
        if re.match(r"^packages:\s*$", raw):
            in_pk = True; continue
        if in_pk and raw and not raw.startswith(" "):
            in_pk = False
        if not in_pk:
            continue
        m = re.match(r"^  ['\"]?/?(@?[^@\s'\"(]+)[@/]([0-9][^:'\"(\s]*)", raw)
        if m and not raw.startswith("   "):
            pkgs.append(make_package(m.group(1), m.group(2), "npm", source))
    return pkgs

def parse_package_json(text: str, source: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ParseError(f"invalid JSON: {e}")
    pkgs: List[Dict[str, Any]] = []
    for key, scope in (("dependencies", "required"), ("devDependencies", "dev"),
                       ("optionalDependencies", "optional")):
        for name, spec in (data.get(key) or {}).items():
            spec = str(spec)
            ver = spec if re.match(r"^\d+\.\d+", spec) else ""
            pkgs.append(make_package(name, ver, "npm", source, scope=scope, direct=True,
                                     extra=None if ver else {"spec": spec}))
    return pkgs

# ── Go ────────────────────────────────────────────────────────

def parse_go_mod(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs: List[Dict[str, Any]] = []
    in_req = False
    replaces: Dict[str, Tuple[str, str]] = {}
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if not line:
            continue
        if line.startswith("require ("):
            in_req = True; continue
        if line.startswith("replace "):
            m = re.match(r"replace\s+(\S+)(?:\s+\S+)?\s+=>\s+(\S+)\s+(\S+)", line)
            if m:
                replaces[m.group(1)] = (m.group(2), m.group(3))
            continue
        if in_req and line == ")":
            in_req = False; continue
        m = None
        if in_req:
            m = re.match(r"^(\S+)\s+(v\S+)", line)
        elif line.startswith("require "):
            m = re.match(r"^require\s+(\S+)\s+(v\S+)", line)
        if m:
            name, ver = m.group(1), m.group(2)
            if name in replaces:
                name, ver = replaces[name]
            pkgs.append(make_package(name, ver, "go", source, direct=not indirect))
    return pkgs

def parse_go_sum(text: str, source: str) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str], str] = {}
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 3:
            continue
        name, ver, h = parts[0], parts[1], parts[2]
        ver = ver.replace("/go.mod", "")
        if (name, ver) not in seen or not raw.split()[1].endswith("/go.mod"):
            seen[(name, ver)] = h
    return [make_package(n, v, "go", source, integrity=h) for (n, v), h in seen.items()]

# ── Rust / Ruby / PHP ─────────────────────────────────────────

def parse_cargo_lock(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs = []
    for p in toml_packages(text):
        src = str(p.get("source", ""))
        pkgs.append(make_package(p.get("name", ""), str(p.get("version", "")), "cargo", source,
                                 scope="required" if src else "local",
                                 integrity=str(p.get("checksum", ""))))
    return pkgs

def parse_gemfile_lock(text: str, source: str) -> List[Dict[str, Any]]:
    pkgs: List[Dict[str, Any]] = []
    in_specs = False
    direct: set = set()
    section_name = ""
    for raw in text.splitlines():
        if raw and not raw.startswith(" "):
            section_name = raw.strip()
            in_specs = False
            continue
        if raw.strip() == "specs:":
            in_specs = True; continue
        if section_name == "DEPENDENCIES":
            m = re.match(r"^  ([A-Za-z0-9_.\-]+)", raw)
            if m:
                direct.add(m.group(1))
            continue
        if in_specs:
            m = re.match(r"^    ([A-Za-z0-9_.\-]+) \(([^)]+)\)", raw)
            if m:
                ver = m.group(2).split("-", 1)[0] if re.search(r"-[a-z]", m.group(2)) else m.group(2)
                pkgs.append(make_package(m.group(1), ver, "gem", source))
    for p in pkgs:
        p["direct"] = p["name"] in direct
    return pkgs

def parse_composer_lock(text: str, source: str) -> List[Dict[str, Any]]:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ParseError(f"invalid JSON: {e}")
    pkgs = []
    for key, scope in (("packages", "required"), ("packages-dev", "dev")):
        for p in data.get(key) or []:
            if not isinstance(p, dict):
                continue
            lic = p.get("license") or []
            pkgs.append(make_package(p.get("name", ""), str(p.get("version", "")).lstrip("v"),
                                     "composer", source, scope=scope,
                                     license_=" OR ".join(lic) if isinstance(lic, list) else str(lic)))
    return pkgs

# ── Registry ──────────────────────────────────────────────────

# (glob, parser, ecosystem, label, priority) — higher priority wins per directory/ecosystem
LOCKFILES: List[Tuple[str, Any, str, str, int]] = [
    ("requirements*.txt",   None,                 "pypi",     "pip requirements", 5),
    ("Pipfile.lock",        parse_pipfile_lock,   "pypi",     "Pipenv lock",      9),
    ("poetry.lock",         parse_poetry_lock,    "pypi",     "Poetry lock",      9),
    ("pyproject.toml",      parse_pyproject,      "pypi",     "PEP 621 manifest", 1),
    ("package-lock.json",   parse_package_lock,   "npm",      "npm lock",         9),
    ("npm-shrinkwrap.json", parse_package_lock,   "npm",      "npm shrinkwrap",   9),
    ("yarn.lock",           parse_yarn_lock,      "npm",      "Yarn lock",        8),
    ("pnpm-lock.yaml",      parse_pnpm_lock,      "npm",      "pnpm lock",        8),
    ("package.json",        parse_package_json,   "npm",      "npm manifest",     1),
    ("go.mod",              parse_go_mod,         "go",       "Go module",        8),
    ("go.sum",              parse_go_sum,         "go",       "Go checksums",     7),
    ("Cargo.lock",          parse_cargo_lock,     "cargo",    "Cargo lock",       9),
    ("Gemfile.lock",        parse_gemfile_lock,   "gem",      "Bundler lock",     9),
    ("composer.lock",       parse_composer_lock,  "composer", "Composer lock",    9),
]

def lockfile_kind(path: Path) -> Optional[Tuple[str, Any, str, str, int]]:
    name = path.name
    for entry in LOCKFILES:
        if fnmatch.fnmatch(name, entry[0]):
            return entry
    if name.endswith(".txt") and "requirement" in name.lower():
        return LOCKFILES[0]
    return None

def parse_lockfile(path: Path, rel: str = "") -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Parse one file. Returns (packages, error). Never raises."""
    kind = lockfile_kind(path)
    if not kind:
        return [], f"unsupported file type: {path.name}"
    try:
        if path.stat().st_size > 64 * 1024 * 1024:
            return [], "file too large (>64 MB)"
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [], f"cannot read: {e}"
    src = rel or str(path)
    try:
        if kind[1] is None:
            pkgs = parse_requirements(text, src, base=path.parent)
        else:
            pkgs = kind[1](text, src)
    except ParseError as e:
        return [], str(e)
    except Exception as e:  # parser bug or exotic syntax — isolate per file
        return [], f"parser error: {type(e).__name__}: {e}"
    for p in pkgs:
        p["lockfile"] = kind[3]
    return [p for p in pkgs if p.get("name")], None
