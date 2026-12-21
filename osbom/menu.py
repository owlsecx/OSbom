from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .modules import module_about, module_advisories, module_diff, module_export, module_formats, module_hashes, module_licenses, module_parse_one, module_policy, module_range_tester, module_scan, module_settings, module_verify_hashes, module_vulns
from .ui import banner, err, hint, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Scan",           "SBOM + advisories + policy"),
    ("2",  C.GREEN,   "Parse Lockfile",      "inspect one lockfile"),
    ("3",  C.GREEN,   "Vulnerability Check", "offline advisory matching + upgrade plan"),
    ("4",  C.CYAN,    "Export SBOM",         "CycloneDX / SPDX / CSV / Markdown / JSON"),
    ("5",  C.CYAN,    "License Hints",       "LICENSE files + package licences"),
    ("6",  C.CYAN,    "Hash Inventory",      "SHA-256 of lockfiles & artifacts"),
    ("7",  C.CYAN,    "Verify Hashes",       "check a sha256 manifest"),
    ("8",  C.MAGENTA, "SBOM Diff",           "added / removed / updated packages"),
    ("9",  C.MAGENTA, "Advisory DB",         "search, load, validate, template"),
    ("10", C.MAGENTA, "Policy Gate",         "fail-on, allowlist, ignore ids"),
    ("11", C.BLUE,    "Range Tester",        "test version range expressions"),
    ("12", C.BLUE,    "Supported Formats",   "inputs & outputs"),
    ("S",  C.YELLOW,  "Settings",            "depth, excludes, policy, formats ..."),
    ("A",  C.YELLOW,  "About",               "version & info"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan,
    "2":  module_parse_one,
    "3":  module_vulns,
    "4":  module_export,
    "5":  module_licenses,
    "6":  module_hashes,
    "7":  module_verify_hashes,
    "8":  module_diff,
    "9":  module_advisories,
    "10": module_policy,
    "11": module_range_tester,
    "12": module_formats,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {type(e).__name__}: {e}")
                hint("Please report this at " + __website__)
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
