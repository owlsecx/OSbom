from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OSbom"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_EXCLUDES = ("node_modules,.git,.hg,.svn,__pycache__,.venv,venv,.tox,"
                     "dist,build,target,.mypy_cache,.pytest_cache,vendor")

_DEFAULT_CONFIG: Dict[str, Any] = {
    "max_depth":        8,
    "exclude_dirs":     _DEFAULT_EXCLUDES,
    "include_dev":      True,
    "builtin_db":       True,
    "advisories_file":  "",
    "fail_on":          "high",
    "allowlist":        "",
    "ignore_ids":       "",
    "default_format":   "cyclonedx",
    "hash_artifacts":   True,
    "max_hash_mb":      64,
    "fetch_timeout":    15.0,
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

def _csv_list(s: Any) -> List[str]:
    if isinstance(s, (list, tuple)):
        return [str(x).strip() for x in s if str(x).strip()]
    return [x.strip() for x in str(s or "").split(",") if x.strip()]
