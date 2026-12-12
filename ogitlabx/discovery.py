from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__
from .access import _CHECKS, install_summary
from .ansi_colour_system import C
from .configuration import CONFIG
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .install_model_merged_view_of_every_file_of_one_gitlab_node import Install
from .path_helpers_root_aware import Ctx
from .positive_controls import finding
from .ui_primitives import stamp

_DISCOVER_FIXED: List[Tuple[str, str]] = [("rb", "/etc/gitlab/gitlab.rb"), ("secrets", "/etc/gitlab/gitlab-secrets.json"),
    ("version", "/opt/gitlab/version-manifest.txt"), ("version", "/opt/gitlab/embedded/service/gitlab-rails/VERSION"),
    ("yml", "/home/git/gitlab/config/gitlab.yml"), ("version", "/home/git/gitlab/VERSION"),
    ("runner", "/etc/gitlab-runner/config.toml"), ("runner", "/home/gitlab-runner/.gitlab-runner/config.toml"),
    ("rb", "/srv/gitlab/config/gitlab.rb"), ("secrets", "/srv/gitlab/config/gitlab-secrets.json"),
    ("sshd", "/etc/ssh/sshd_config"),]


_DISCOVER_DIRS: List[str] = ["/etc/gitlab", "/var/opt/gitlab/nginx/conf", "/srv/gitlab/config",
                             "/srv/gitlab/data/nginx/conf", "/etc/gitlab-runner"]


def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    if n == "gitlab-secrets.json" or (n.startswith("gitlab-secrets") and n.endswith(".json")):
        return "secrets"
    if n in ("gitlab.rb", "gitlab.rb.template") or (n.endswith(".rb") and "gitlab" in n):
        return "rb"
    if n in ("gitlab.yml", "gitlab.yaml"):
        return "yml"
    if n == "config.toml":
        return "runner"
    if "show-config" in n or "show_config" in n or n == "gitlab-ctl-config.json":
        return "showcfg"
    if n == "version-manifest.txt" or n == "version":
        return "version"
    if n == "sshd_config":
        return "sshd"
    if n.endswith(".conf") and ("nginx" in str(p.parent).lower() or n.startswith("gitlab-")):
        return "nginx"
    if n.endswith(".json"):
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                head = f.read(4096)
            if re.search(r"\"(gitlab|gitlab_rails|gitlab-rails|external_url)\"\s*:", head):
                return "showcfg"
        except OSError:
            return None
    if n.endswith(".rb"):
        return "rb"
    return None


def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    """Find GitLab Omnibus / source-install / runner configuration under an offline root (or /)."""
    ctx = Ctx(str(root)) if str(root) != "/" else Ctx(None)
    found: Dict[str, List[Path]] = {}
    lim = limit or int(CONFIG.get("max_files", 400))
    count = 0

    def add(kind: str, p: Path) -> None:
        nonlocal count
        if count >= lim:
            return
        lst = found.setdefault(kind, [])
        if p not in lst:
            lst.append(p)
            count += 1

    for kind, sp in _DISCOVER_FIXED:
        p = ctx.real(sp)
        if p.is_file():
            add(kind, p)
    for d in _DISCOVER_DIRS:
        base = ctx.real(d)
        if not base.is_dir():
            continue
        for dp, dn, fn in os.walk(base):
            depth = len(Path(dp).relative_to(base).parts)
            if depth >= int(CONFIG.get("max_depth", 6)):
                dn[:] = []
            dn[:] = [x for x in dn if x not in ("ssl", "trusted-certs", "config_backup")]
            for name in sorted(fn):
                p = Path(dp) / name
                if name.endswith((".bak", ".orig", "~")) and "gitlab.rb" not in name:
                    continue
                kind = classify_path(p)
                if kind == "rb" and name != "gitlab.rb":
                    kind = "rb" if name.endswith(".rb") else None
                if kind == "version" and "nginx" in dp:
                    kind = None
                if kind:
                    add(kind, p)
    if "rb" in found and len(found["rb"]) > 1:
        primary = [p for p in found["rb"] if p.name == "gitlab.rb"]
        found["rb"] = primary or found["rb"][:1]
    return found


def expand_dir(p: Path) -> Dict[str, List[Path]]:
    out: Dict[str, List[Path]] = {}
    for dp, dn, fn in os.walk(p):
        if len(Path(dp).relative_to(p).parts) >= int(CONFIG.get("max_depth", 6)):
            dn[:] = []
        for name in sorted(fn):
            q = Path(dp) / name
            k = classify_path(q)
            if k:
                out.setdefault(k, []).append(q)
    return out


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OGL-072", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))


def audit_install(I: Install) -> Dict[str, Any]:
    t0 = time.time()
    if not I.texts and not I.read_errors:
        I.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in I.read_errors:
        ff.append(finding("OGL-073", file=disp, evidence=e))
    for name, fn in _CHECKS:
        _safe_run(ff, lambda fn=fn: fn(I), I.display)
    summary: Dict[str, Any] = {}
    try:
        summary = install_summary(I)
    except Exception as e:
        ff.append(finding("OGL-072", file=I.display, evidence=type(e).__name__ + ": " + str(e)))
    ff.append(finding("OGL-071", file=I.display, evidence=str(len(I.settings)) + " settings, " +
                      str(sum(len(v) for v in I.files.values())) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {"target": I.display, "path": I.display, "kind": "gitlab",
        "role": summary.get("role", "GitLab node"), "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",}


def build_install(targets: Dict[str, List[Path]], ctx: Ctx, display: str = "") -> Install:
    I = Install(ctx, display or "GitLab")
    for kind, paths in targets.items():
        for p in paths:
            if p.is_dir():
                for k2, ps in expand_dir(p).items():
                    for q in ps:
                        I.add(k2, q)
            elif kind in I.files:
                I.add(kind, p)
    if not display:
        first = next((ps[0] for k in ("rb", "yml", "showcfg", "runner", "nginx", "secrets")
                      for ps in [I.files[k]] if ps), None)
        I.display = (str(ctx.root) if ctx.root else (ctx.display(first) if first else "GitLab"))
    return I.load()


def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, display: str = "") -> Dict[str, Any]:
    """targets: kind → list of files / directories; all are merged into one GitLab node view."""
    reports: List[Dict[str, Any]] = []
    if any(targets.values()):
        reports.append(audit_install(build_install(targets, ctx, display)))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OGitlabX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": compute_score(allf)}


def merge_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    reports = [r for res in results for r in res["reports"]]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OGitlabX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": results[0].get("root") if results else None, "reports": reports, "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
