from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .path_helpers_root_aware import Ctx, is_world_readable
from .positive_controls import finding
from .value_helpers import mask_secret, parse_gitlab_rb, rbk, short, tb, url_scheme
from .yaml_lite_toml_lite_json import load_json_export, parse_toml_lite, parse_yaml_lite

_YML_MAP: List[Tuple[str, str]] = [  # gitlab.yml path → gitlab.rb dotted key
    ("gitlab.signup_enabled", "gitlab_rails.gitlab_signup_enabled"),
    ("gitlab.default_can_create_group", "gitlab_rails.gitlab_default_can_create_group"),
    ("gitlab.username_changing_enabled", "gitlab_rails.gitlab_username_changing_enabled"),
    ("gitlab.usage_ping_enabled", "gitlab_rails.usage_ping_enabled"),
    ("gitlab.trusted_proxies", "gitlab_rails.trusted_proxies"),
    ("gitlab.content_security_policy", "gitlab_rails.content_security_policy"),
    ("omniauth.enabled", "gitlab_rails.omniauth_enabled"),
    ("omniauth.allow_single_sign_on", "gitlab_rails.omniauth_allow_single_sign_on"),
    ("omniauth.block_auto_created_users", "gitlab_rails.omniauth_block_auto_created_users"),
    ("omniauth.auto_link_user", "gitlab_rails.omniauth_auto_link_user"),
    ("omniauth.allow_bypass_two_factor", "gitlab_rails.omniauth_allow_bypass_two_factor"),
    ("omniauth.providers", "gitlab_rails.omniauth_providers"), ("ldap.enabled", "gitlab_rails.ldap_enabled"),
    ("ldap.servers", "gitlab_rails.ldap_servers"), ("registry.enabled", "gitlab_rails.registry_enabled"),
    ("pages.enabled", "gitlab_pages.enable"), ("pages.access_control", "gitlab_pages.access_control"),
    ("backup.keep_time", "gitlab_rails.backup_keep_time"), ("backup.path", "gitlab_rails.backup_path"),
    ("backup.archive_permissions", "gitlab_rails.backup_archive_permissions"),
    ("backup.upload.connection", "gitlab_rails.backup_upload_connection"),
    ("backup.upload.remote_directory", "gitlab_rails.backup_upload_remote_directory"),
    ("backup.upload.storage_options", "gitlab_rails.backup_upload_storage_options"),
    ("monitoring.ip_whitelist", "gitlab_rails.monitoring_whitelist"),
    ("gitlab_shell.ssh_port", "gitlab_rails.gitlab_shell_ssh_port"), ("gitlab_shell.secret_file", "gitlab_shell.secret_file"),
    ("rack_attack.git_basic_auth", "gitlab_rails.rack_attack_git_basic_auth"),]


class Install:
    def __init__(self, ctx: Ctx, display: str) -> None:
        self.ctx = ctx
        self.display = display
        self.settings: Dict[str, Tuple[Any, str, int]] = {}
        self.assign_count: Dict[str, List[Tuple[str, int]]] = {}
        self.files: Dict[str, List[Path]] = {k: [] for k in
                                             ("rb", "yml", "showcfg", "nginx", "runner", "secrets", "version", "sshd")}
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.unparsed: List[Tuple[str, int, str]] = []
        self.runners: List[Tuple[str, Dict[str, Any]]] = []
        self.top_keys: List[Tuple[str, str, int]] = []
        self.version: Optional[str] = None
        self.version_src: str = ""

    # ── loading ────────────────────────────────────────────────
    def add(self, kind: str, p: Path) -> None:
        if p not in self.files[kind]:
            self.files[kind].append(p)

    def _read(self, p: Path) -> Optional[str]:
        disp = self.ctx.display(p)
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                return f.read(4 * 1024 * 1024)
        except OSError as e:
            self.read_errors.append((disp, type(e).__name__ + ": " + (e.strerror or str(e))))
            return None

    def _set(self, key: str, val: Any, disp: str, line: int, explicit: bool = True) -> None:
        if explicit:
            self.assign_count.setdefault(key, []).append((disp, line))
        self.settings[key] = (val, disp, line)
        if isinstance(val, dict):
            for k, v in val.items():
                self._set(key + "." + str(k), v, disp, line, explicit=False)

    def _set_default(self, key: str, val: Any, disp: str, line: int) -> None:
        if key not in self.settings:
            self._set(key, val, disp, line, explicit=False)

    def load(self) -> "Install":
        for p in self.files["rb"]:
            txt = self._read(p)
            if txt is None:
                continue
            disp = self.ctx.display(p)
            self.texts[disp] = txt
            assigns, bad = parse_gitlab_rb(txt)
            for key, val, ln in assigns:
                self._set(key, val, disp, ln)
                self.top_keys.append((key.split(".")[0], disp, ln))
            self.unparsed.extend((disp, ln, s) for ln, s in bad)
        for p in self.files["yml"]:
            txt = self._read(p)
            if txt is None:
                continue
            disp = self.ctx.display(p)
            data = parse_yaml_lite(txt)
            prod = data.get("production") if isinstance(data.get("production"), dict) else data
            if not isinstance(prod, dict):
                continue
            g = prod.get("gitlab") if isinstance(prod.get("gitlab"), dict) else {}
            host = g.get("host")
            if host:
                https = tb(g.get("https"))
                self._set_default("external_url", ("https" if https else "http") + "://" + str(host), disp, 0)
            for ypath, key in _YML_MAP:
                cur: Any = prod
                for part in ypath.split("."):
                    cur = cur.get(part) if isinstance(cur, dict) else None
                if cur is not None:
                    self._set_default(key, cur, disp, 0)
            reg = prod.get("registry") if isinstance(prod.get("registry"), dict) else {}
            if reg.get("api_url"):
                self._set_default("gitlab_rails.registry_api_url", reg.get("api_url"), disp, 0)
            pg = prod.get("pages") if isinstance(prod.get("pages"), dict) else {}
            if pg.get("host"):
                self._set_default("pages_external_url", ("https" if tb(pg.get("https")) else "http") + "://" +
                                  str(pg.get("host")), disp, 0)
        for p in self.files["showcfg"]:
            txt = self._read(p)
            if txt is None:
                continue
            disp = self.ctx.display(p)
            data = load_json_export(txt)
            if data is None:
                self.unparsed.append((disp, 0, "show-config export is not JSON"))
                continue
            merged: Dict[str, Any] = {}
            for k, v in data.items():
                if k != "gitlab":
                    merged[k.replace("-", "_")] = v
            g = data.get("gitlab")
            if isinstance(g, dict):
                for k, v in g.items():
                    merged[k.replace("-", "_")] = v
            for k, v in merged.items():
                if isinstance(v, dict):
                    v = {str(a).replace("-", "_"): b for a, b in v.items()}
                self._set_default(k, v, disp, 0)
                if isinstance(v, dict):
                    for a, b in v.items():
                        self._set_default(k + "." + a, b, disp, 0)
            if not self.version:
                ver = (data.get("gitlab", {}) or {}).get("gitlab_rails", {}) if isinstance(data.get("gitlab"), dict) else {}
                if isinstance(ver, dict) and ver.get("version"):
                    self.version, self.version_src = str(ver.get("version")), disp
        for p in self.files["runner"]:
            txt = self._read(p)
            if txt is None:
                continue
            disp = self.ctx.display(p)
            self.texts[disp] = txt
            data, bad = parse_toml_lite(txt)
            self.runners.append((disp, data))
            self.unparsed.extend((disp, ln, s) for ln, s in bad)
        for p in self.files["nginx"]:
            txt = self._read(p)
            if txt is not None:
                self.texts[self.ctx.display(p)] = txt
        for p in self.files["version"]:
            txt = self._read(p)
            if txt and not self.version:
                m = re.search(r"(\d+\.\d+\.\d+)", txt.splitlines()[0] if txt.splitlines() else "")
                if m:
                    self.version, self.version_src = m.group(1), self.ctx.display(p)
        return self

    # ── access ─────────────────────────────────────────────────
    def has(self, key: str) -> bool:
        return key in self.settings

    def v(self, key: str, default: Any = None) -> Any:
        t = self.settings.get(key)
        return default if t is None else t[0]

    def loc(self, key: str) -> Tuple[str, int]:
        t = self.settings.get(key)
        if t is None:
            return (self.primary(), 0)
        return (t[1], t[2])

    def primary(self) -> str:
        for k in ("rb", "yml", "showcfg"):
            if self.files[k]:
                return self.ctx.display(self.files[k][0])
        return self.display

    def keys_under(self, prefix: str) -> List[str]:
        pre = prefix + "."
        return [k for k in self.settings if k.startswith(pre)]

    def f(self, rid: str, key: str, evidence: str = "", severity: Optional[str] = None,
          title: Optional[str] = None) -> Dict[str, Any]:
        fl, ln = self.loc(key)
        return finding(rid, evidence=evidence or (rbk(key) + " = " + short(self.v(key))),
                       file=fl, line=ln, severity=severity, title=title)

    def secret_ev(self, key: str) -> str:
        return rbk(key) + " = '" + mask_secret(self.v(key)) + "'"

    def rb_world_readable(self) -> bool:
        return any(is_world_readable(p) for p in self.files["rb"])

    def is_https(self) -> bool:
        return url_scheme(self.v("external_url", "")) == "https"
