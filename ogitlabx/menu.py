from __future__ import annotations

import sys
import time

from . import ansi_colour_system as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import _module_audit_kind, module_about, module_audit_root, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [("1",  C.GREEN,   "Audit gitlab.rb",      "/etc/gitlab/gitlab.rb (+ secrets perms)"),
    ("2",  C.GREEN,   "Audit gitlab.yml",     "source installation config"),
    ("3",  C.GREEN,   "Audit show-config",    "gitlab-ctl show-config JSON / text"),
    ("4",  C.GREEN,   "Audit Runner",         "gitlab-runner config.toml"),
    ("5",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("6",  C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("7",  C.MAGENTA, "Hardened Templates",   "secure gitlab.rb / Runner config.toml"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"), ("X",  C.RED,     "Exit",                 ""),]


_DISPATCH = {"1": lambda: _module_audit_kind("rb"), "2": lambda: _module_audit_kind("yml"),
    "3": lambda: _module_audit_kind("showcfg"), "4": lambda: _module_audit_kind("runner"), "5": module_audit_root,
    "6": module_scan_local, "7": module_hardening_template, "R": module_rules, "E": module_explain, "D": module_demo,
    "S": module_settings, "A": module_about,}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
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
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
