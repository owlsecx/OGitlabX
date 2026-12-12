from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_self_test import run_demo
from .discovery import audit_targets, discover, filter_min
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .path_helpers_root_aware import Ctx
from .rendering import render_result, top_actions
from .rule_catalogue_id_metadata_cwe_mitre_att_ck_mapping import RULES
from .save import _safe_name, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)


def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


_KIND_HINTS: Dict[str, Tuple[str, str, str]] = {
    "rb": ("Audit gitlab.rb", "/etc/gitlab/gitlab.rb (Omnibus). gitlab-secrets.json beside it is permission-checked.",
           "Path to gitlab.rb"),
    "yml": ("Audit gitlab.yml", "config/gitlab.yml of a source installation (e.g. /home/git/gitlab/config/gitlab.yml).",
            "Path to gitlab.yml"),
    "showcfg": ("Audit show-config export", "Output of `sudo gitlab-ctl show-config > show-config.json` (JSON or text).",
                "Path to export"),
    "runner": ("Audit Runner config.toml", "/etc/gitlab-runner/config.toml or ~/.gitlab-runner/config.toml.",
               "Path to config.toml"),}


def _module_audit_kind(kind: str) -> None:
    title, h, prompt = _KIND_HINTS[kind]
    print_header(title)
    hint(h)
    p = _ask_path(prompt)
    if not p:
        return
    targets: Dict[str, List[Path]] = {kind: [p]}
    if kind == "rb":
        sec = p.parent / "gitlab-secrets.json"
        if sec.is_file():
            targets["secrets"] = [sec]
            info("gitlab-secrets.json found beside gitlab.rb — permissions will be checked (contents never read).")
        for cand in (p.parent / "config.toml", p.parent.parent / "gitlab-runner" / "config.toml"):
            if cand.is_file():
                targets.setdefault("runner", []).append(cand)
                info("Runner config found: " + str(cand))
    _run_and_show(targets, Ctx(None), _safe_name(str(p)))


def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering GitLab configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No GitLab configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(8) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted VM image, Docker volume (/srv/gitlab) or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Reads /etc/gitlab, /var/opt/gitlab/nginx/conf, /etc/gitlab-runner, /opt/gitlab … Read-only, no network.")
    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
        warn("Not running as root — /etc/gitlab/gitlab.rb is usually 0600 and may be unreadable.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OGL-014 or 14)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "Omnibus gitlab.rb", "2": "GitLab Runner config.toml"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "gitlab", "2": "runner"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OGitlabX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections, no gitlab-ctl calls.")
    hint("Scope: GitLab Omnibus / self-managed application config (gitlab.rb, gitlab.yml, show-config, rendered")
    hint("NGINX, Runner config.toml). Git daemon/cgit, repo secrets, generic CI, Jenkins and Harbor are out of scope.")
    hint("Audit only systems you own or are authorised to assess.")
