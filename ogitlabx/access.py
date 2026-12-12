from __future__ import annotations

import difflib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .install_model_merged_view_of_every_file_of_one_gitlab_node import Install
from .knowledge_base import OMNIBUS_KEYS, _DANGEROUS_CAPS, _GITLAB_LATEST, _LEGACY_PROTO_RE, _PUBLIC_OAUTH, _SECRETISH_RE, _SENSITIVE_MOUNTS, _WEAK_CIPHER_RE
from .path_helpers_root_aware import file_mode, is_group_writable, is_world_readable, is_world_writable, mode_str
from .positive_controls import finding
from .value_helpers import as_list, is_any_addr, is_literal_secret, is_network_bind, mask_secret, open_cidr, rbk, short, strip_rb_comment, tb, to_int, url_host, url_scheme
from .yaml_lite_toml_lite_json import parse_yaml_lite

FL = List[Dict[str, Any]]


def check_urls(I: Install) -> FL:
    ff: FL = []
    ext = I.v("external_url")
    if ext and url_scheme(ext) == "http":
        ff.append(I.f("OGL-001", "external_url", "external_url '" + str(ext) + "'"))
    elif url_scheme(ext) == "https":
        ff.append(I.f("OGL-075", "external_url", "external_url '" + str(ext) + "'"))
    https = I.is_https()
    if https and tb(I.v("nginx.redirect_http_to_https")) is False:
        ff.append(I.f("OGL-002", "nginx.redirect_http_to_https"))
    if https and tb(I.v("nginx.listen_https")) is not False:
        le = tb(I.v("letsencrypt.enable"))
        cert = str(I.v("nginx.ssl_certificate", "") or "")
        if le is False and not cert:
            ff.append(I.f("OGL-003", "letsencrypt.enable", "letsencrypt['enable'] = false, nginx['ssl_certificate'] unset"))
        if cert and re.search(r"self[-_]?sign|snakeoil|selfsigned|localhost\.crt|dummy|example", cert, re.I):
            ff.append(I.f("OGL-004", "nginx.ssl_certificate"))
    for key, rid in (("registry_external_url", "OGL-005"), ("pages_external_url", "OGL-006"),
                     ("mattermost_external_url", "OGL-007")):
        u = I.v(key)
        if u and url_scheme(u) == "http":
            ff.append(I.f(rid, key, key + " '" + str(u) + "'"))
    return ff


def check_nginx_rb(I: Install) -> FL:
    ff: FL = []
    for prefix in ("nginx", "registry_nginx", "pages_nginx", "mattermost_nginx"):
        prot = I.v(prefix + ".ssl_protocols")
        if prot and _LEGACY_PROTO_RE.search(str(prot)):
            ff.append(I.f("OGL-008", prefix + ".ssl_protocols"))
        ciph = I.v(prefix + ".ssl_ciphers")
        if ciph and _WEAK_CIPHER_RE.search(str(ciph)):
            bad = sorted({m.group(2) for m in _WEAK_CIPHER_RE.finditer(str(ciph))})
            ff.append(I.f("OGL-009", prefix + ".ssl_ciphers", rbk(prefix + ".ssl_ciphers") + " enables " + ", ".join(bad)))
    hsts = I.v("nginx.hsts_max_age")
    if I.is_https() and hsts is not None and to_int(hsts) == 0:
        ff.append(I.f("OGL-010", "nginx.hsts_max_age"))
    rip = I.v("nginx.real_ip_trusted_addresses")
    if open_cidr(rip):
        ff.append(I.f("OGL-013", "nginx.real_ip_trusted_addresses"))
    return ff


def _nginx_server_blocks(text: str) -> List[Tuple[int, str]]:
    """Return (line, body) of every top-level server { … } block."""
    out: List[Tuple[int, str]] = []
    for m in re.finditer(r"(^|\n)\s*server\s*\{", text):
        start = m.end()
        depth, i = 1, start
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        out.append((text.count("\n", 0, m.end()) + 1, text[start:i - 1]))
    return out


def check_nginx_rendered(I: Install) -> FL:
    ff: FL = []
    for p in I.files["nginx"]:
        disp = I.ctx.display(p)
        text = I.texts.get(disp)
        if text is None:
            continue
        clean = "\n".join(strip_rb_comment(ln) for ln in text.splitlines())
        for m in re.finditer(r"^\s*ssl_protocols\s+([^;]+);", clean, re.M):
            if _LEGACY_PROTO_RE.search(m.group(1)):
                ff.append(finding("OGL-012", file=disp, line=clean.count("\n", 0, m.start()) + 1,
                                  evidence="ssl_protocols " + m.group(1).strip()))
        for m in re.finditer(r"^\s*ssl_ciphers\s+['\"]?([^;'\"]+)", clean, re.M):
            if _WEAK_CIPHER_RE.search(m.group(1)):
                ff.append(finding("OGL-009", file=disp, line=clean.count("\n", 0, m.start()) + 1,
                                  evidence="ssl_ciphers " + short(m.group(1).strip(), 50)))
        for ln, body in _nginx_server_blocks(clean):
            listens = re.findall(r"^\s*listen\s+([^;]+);", body, re.M)
            plain = [x for x in listens if re.search(r"(^|:)80(\s|$)", x.strip()) and "ssl" not in x]
            has_ssl = any("ssl" in x or re.search(r"(^|:)443(\s|$)", x.strip()) for x in listens)
            redirect = re.search(r"return\s+30[18]\s+https://|rewrite\s+\^.*https://", body)
            if plain and not has_ssl and not redirect and re.search(r"proxy_pass|location\s", body):
                sn = re.search(r"server_name\s+([^;]+);", body)
                ff.append(finding("OGL-011", file=disp, line=ln,
                                  evidence="listen " + plain[0].strip() + (" server_name " + sn.group(1).strip() if sn else "")))
    return ff


def _two_factor_enforced(I: Install) -> Tuple[Optional[bool], str]:
    for k in ("gitlab_rails.require_two_factor_authentication", "gitlab_rails.two_factor_authentication",
              "gitlab_rails.two_factor_enforced", "gitlab_rails.require_two_factor"):
        if I.has(k):
            return tb(I.v(k)), k
    for k in I.keys_under("gitlab_rails"):
        if "two_factor" in k and "grace" not in k and "bypass" not in k:
            return tb(I.v(k)), k
    return None, ""


def check_auth(I: Install) -> FL:
    ff: FL = []
    sk = "gitlab_rails.gitlab_signup_enabled"
    signup = tb(I.v(sk))
    if signup is True:
        ff.append(I.f("OGL-014", sk))
        if tb(I.v("gitlab_rails.send_user_confirmation_email")) is False or \
                str(I.v("gitlab_rails.email_confirmation_setting", "")).lower() == "off":
            key = "gitlab_rails.send_user_confirmation_email" if I.has("gitlab_rails.send_user_confirmation_email") \
                else "gitlab_rails.email_confirmation_setting"
    elif signup is False:
        ff.append(I.f("OGL-077", sk))
    tfa, tkey = _two_factor_enforced(I)
    pw_web = I.v("gitlab_rails.password_authentication_enabled_for_web")
    if tfa is True:
        ff.append(I.f("OGL-076", tkey))
    elif tb(pw_web) is not False and (I.files["rb"] or I.files["yml"] or I.files["showcfg"]):
        ev = ("password_authentication_enabled_for_web = " + short(pw_web) if pw_web is not None else "password login (default)")
        ev += "; " + (rbk(tkey) + " = " + short(I.v(tkey)) if tkey else "two-factor enforcement not configured")
        key = tkey or ("gitlab_rails.password_authentication_enabled_for_web" if pw_web is not None else "external_url")
        sev = "medium" if (tkey or pw_web is not None) else "low"
        ff.append(I.f("OGL-015", key, ev, severity=sev))
    ck = "gitlab_rails.gitlab_default_can_create_group"
    if tb(I.v(ck)) is True:
        ff.append(I.f("OGL-016", ck))
    elif not I.has(ck) and I.files["rb"]:
        ff.append(finding("OGL-016", file=I.primary(), severity="low",
                          evidence="gitlab_default_can_create_group not set (GitLab default: true)"))
    irp = I.v("gitlab_rails.initial_root_password")
    if is_literal_secret(irp):
        ff.append(I.f("OGL-017", "gitlab_rails.initial_root_password", I.secret_ev("gitlab_rails.initial_root_password")))
    rt = I.v("gitlab_rails.initial_shared_runners_registration_token")
    if is_literal_secret(rt):
        ff.append(I.f("OGL-018", "gitlab_rails.initial_shared_runners_registration_token",
                      I.secret_ev("gitlab_rails.initial_shared_runners_registration_token")))
    if tb(I.v("gitlab_rails.rack_attack_git_basic_auth.enabled")) is False:
        ff.append(I.f("OGL-019", "gitlab_rails.rack_attack_git_basic_auth.enabled"))
    return ff


def _providers(I: Install) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in as_list(I.v("gitlab_rails.omniauth_providers")):
        if isinstance(p, dict):
            out.append(p)
    return out


def _walk(obj: Any, path: str = "") -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk(v, (path + "." if path else "") + str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_walk(v, path + "[" + str(i) + "]"))
    else:
        out.append((path, obj))
    return out


def check_sso(I: Install) -> FL:
    ff: FL = []
    sk = "gitlab_rails.omniauth_allow_single_sign_on"
    sso = I.v(sk)
    provs = _providers(I)
    names = [str(p.get("name", "")) for p in provs]
    open_sso = False
    if tb(sso) is True:
        open_sso = True
        ff.append(I.f("OGL-020", sk, rbk(sk) + " = true (all providers: " + (", ".join(names) or "any") + ")"))
    elif isinstance(sso, list):
        pub = [s for s in sso if str(s) in _PUBLIC_OAUTH]
        open_sso = bool(sso)
        if pub:
            ff.append(I.f("OGL-020", sk, rbk(sk) + " includes public provider(s): " + ", ".join(map(str, pub))))
    if open_sso and tb(I.v("gitlab_rails.omniauth_block_auto_created_users")) is False:
        ff.append(I.f("OGL-021", "gitlab_rails.omniauth_block_auto_created_users"))
    al = I.v("gitlab_rails.omniauth_auto_link_user")
    if tb(al) is True or (isinstance(al, list) and al):
        ff.append(I.f("OGL-022", "gitlab_rails.omniauth_auto_link_user"))
    by = I.v("gitlab_rails.omniauth_allow_bypass_two_factor")
    if tb(by) is True or (isinstance(by, list) and by):
        ff.append(I.f("OGL-023", "gitlab_rails.omniauth_allow_bypass_two_factor"))
    pk = "gitlab_rails.omniauth_providers"
    for p in provs:
        name = str(p.get("name", "?"))
        label = "provider '" + name + "'"
        args = p.get("args") if isinstance(p.get("args"), dict) else {}
        if name == "saml":
            if not args.get("idp_cert") and not args.get("idp_cert_fingerprint") and \
                    not args.get("idp_cert_multi") and not args.get("idp_metadata_url"):
                ff.append(I.f("OGL-024", pk, label + ": no idp_cert / idp_cert_fingerprint"))
        for path, val in _walk(p):
            if isinstance(val, str) and re.match(r"^http://", val.strip(), re.I):
                h = url_host(val)
                if h not in ("localhost", "127.0.0.1") and not h.endswith(".local"):
                    ff.append(I.f("OGL-025", pk, label + ": " + path + " = " + val.strip()))
            leaf = path.rsplit(".", 1)[-1].lower()
            if leaf in ("app_secret", "client_secret", "secret", "consumer_secret", "private_key") and \
                    is_literal_secret(val):
                ff.append(I.f("OGL-026", pk, label + ": " + path + " = '" + mask_secret(val) + "'"))
    return ff


def _ldap_servers(I: Install) -> List[Tuple[str, Dict[str, Any]]]:
    raw = I.v("gitlab_rails.ldap_servers")
    if isinstance(raw, str):
        raw = parse_yaml_lite(raw)
    out: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(raw, dict):
        if any(k in raw for k in ("host", "port", "base", "encryption", "method")):
            out.append(("main", raw))
        else:
            for k, v in raw.items():
                if isinstance(v, dict):
                    out.append((str(k), v))
    return out


def check_ldap(I: Install) -> FL:
    ff: FL = []
    servers = _ldap_servers(I)
    if not servers or tb(I.v("gitlab_rails.ldap_enabled")) is False:
        return ff
    k = "gitlab_rails.ldap_servers"
    for name, s in servers:
        lab = "ldap '" + name + "'"
        enc = str(s.get("encryption", s.get("method", "")) or "").lower()
        if enc in ("plain", ""):
            ff.append(I.f("OGL-028", k, lab + ": encryption " + (enc or "unset (defaults to plain)"),
                          severity="high" if enc == "plain" else "medium"))
        if tb(s.get("verify_certificates")) is False:
            ff.append(I.f("OGL-027", k, lab + ": verify_certificates false"))
        tls = s.get("tls_options") if isinstance(s.get("tls_options"), dict) else {}
        if str(tls.get("verify_mode", "")).lower() in ("none", "verify_none", "0"):
            ff.append(I.f("OGL-027", k, lab + ": tls_options verify_mode none"))
        pw = s.get("password", s.get("bind_password"))
        if is_literal_secret(pw):
            ff.append(I.f("OGL-029", k, lab + ": password '" + mask_secret(pw) + "'",
                          severity="high" if I.rb_world_readable() else None))
    return ff


_INLINE_SECRET_KEYS: Tuple[str, ...] = (
    "gitlab_shell.secret_token", "gitaly.auth_token", "gitaly.configuration.auth.token", "praefect.auth_token",
    "praefect.configuration.auth.token", "registry.http_secret", "gitlab_workhorse.secret",
    "gitlab_pages.api_secret_key", "gitlab_pages.auth_secret", "gitlab_kas.api_secret_key",
    "gitlab_kas.private_api_secret_key", "gitlab_rails.incoming_email_password",
    "gitlab_rails.service_desk_email_password", "consul.configuration.encrypt", "pgbouncer.password",
    "postgresql.sql_replication_password", "patroni.password", "gitlab_rails.geo_node_secret",
    "mattermost.gitlab_secret", "gitlab_rails.secret_key_base", "gitlab_rails.db_key_base", "gitlab_rails.otp_key_base",)


def check_secrets(I: Install) -> FL:
    ff: FL = []
    wr = I.rb_world_readable()
    sk = "gitlab_rails.smtp_password"
    if is_literal_secret(I.v(sk)):
        ff.append(I.f("OGL-030", sk, I.secret_ev(sk) + (" (gitlab.rb world-readable)" if wr else ""),
                      severity="critical" if wr else None))
    for key in ("gitlab_rails.db_password", "postgresql.sql_user_password_plain", "geo_secondary.db_password"):
        if is_literal_secret(I.v(key)):
            ff.append(I.f("OGL-031", key, I.secret_ev(key), severity="high" if wr else None))
    for key in ("redis.password", "gitlab_rails.redis_password", "redis.master_password", "gitlab_rails.redis_sentinels_password"):
        if is_literal_secret(I.v(key)):
            ff.append(I.f("OGL-032", key, I.secret_ev(key), severity="high" if wr else None))
    conn = I.v("gitlab_rails.backup_upload_connection")
    if isinstance(conn, dict):
        for k in ("aws_secret_access_key", "google_json_key_string", "google_storage_secret_access_key",
                  "azure_storage_access_key", "aws_session_token"):
            if is_literal_secret(conn.get(k)):
                ff.append(I.f("OGL-033", "gitlab_rails.backup_upload_connection",
                              "backup_upload_connection " + k + " = '" + mask_secret(conn.get(k)) + "'",
                              severity="critical" if wr else None))
    for key in _INLINE_SECRET_KEYS:
        if I.has(key) and is_literal_secret(I.v(key)):
            ff.append(I.f("OGL-034", key, I.secret_ev(key)))
    if tb(I.v("gitlab_rails.smtp_enable")) is True:
        vm = str(I.v("gitlab_rails.smtp_openssl_verify_mode", "") or "").lower()
        notls = tb(I.v("gitlab_rails.smtp_tls")) is not True and tb(I.v("gitlab_rails.smtp_enable_starttls_auto")) is False
        if vm == "none":
            ff.append(I.f("OGL-035", "gitlab_rails.smtp_openssl_verify_mode"))
        elif notls:
            ff.append(I.f("OGL-035", "gitlab_rails.smtp_enable_starttls_auto",
                          "smtp_tls not set, smtp_enable_starttls_auto = false"))
    return ff


def _has_literal_secrets(I: Install) -> bool:
    for key in ("gitlab_rails.smtp_password", "gitlab_rails.db_password", "redis.password",
                "gitlab_rails.initial_root_password", "gitlab_rails.redis_password") + _INLINE_SECRET_KEYS:
        if is_literal_secret(I.v(key)):
            return True
    conn = I.v("gitlab_rails.backup_upload_connection")
    return isinstance(conn, dict) and any(is_literal_secret(conn.get(k)) for k in
                                          ("aws_secret_access_key", "google_json_key_string", "azure_storage_access_key"))


def check_perms(I: Install) -> FL:
    ff: FL = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p in I.files["secrets"]:
        disp = I.ctx.display(p)
        m = file_mode(p)
        if m is None:
            continue
        if is_world_readable(p) or is_world_writable(p):
            ff.append(finding("OGL-036", file=disp, evidence="mode " + mode_str(p) + " (contents not read)"))
        elif m & 0o077:
            ff.append(finding("OGL-037", file=disp, evidence="mode " + mode_str(p)))
        else:
            ff.append(finding("OGL-078", file=disp, evidence="mode " + mode_str(p)))
    secrets = _has_literal_secrets(I)
    for p in I.files["rb"]:
        disp = I.ctx.display(p)
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("OGL-039", file=disp, evidence="mode " + mode_str(p)))
        if is_world_readable(p):
            ff.append(finding("OGL-038", file=disp, severity="high" if secrets else "medium",
                              evidence="mode " + mode_str(p) + (" and holds literal secrets" if secrets else "")))
        par = p.parent
        if par.name == "gitlab" and is_world_writable(par):
            ff.append(finding("OGL-039", file=I.ctx.display(par), evidence="directory mode " + mode_str(par)))
    for p in I.files["runner"]:
        if is_world_readable(p):
            ff.append(finding("OGL-040", file=I.ctx.display(p), evidence="mode " + mode_str(p)))
    return ff


def check_registry(I: Install) -> FL:
    ff: FL = []
    regkeys = I.keys_under("registry") + [k for k in I.keys_under("gitlab_rails") if "registry" in k]
    for k in regkeys:
        leaf = k.rsplit(".", 1)[-1].lower()
        if "anonymous" in leaf and (tb(I.v(k)) is True or str(I.v(k)).lower() in ("pull", "read")):
            ff.append(I.f("OGL-041", k))
    auth = I.v("registry.auth")
    if I.has("registry.auth") and (auth is None or tb(auth) is False):
        ff.append(I.f("OGL-041", "registry.auth", "registry['auth'] disabled (no token realm)"))
    return ff


def check_services(I: Install) -> FL:
    ff: FL = []
    ng_off = tb(I.v("nginx.enable")) is False
    listen = I.v("puma.listen")
    port = I.v("puma.port")
    if ng_off and (port is not None or listen is not None):
        if listen is None or is_network_bind(listen):
            key = "puma.listen" if listen is not None else "puma.port"
            ff.append(I.f("OGL-042", key, "nginx['enable'] = false, " + rbk(key) + " = " + short(I.v(key))))
    elif listen is not None and is_any_addr(listen):
        ff.append(I.f("OGL-042", "puma.listen", severity="medium"))
    for key in ("gitaly.listen_addr", "gitaly.configuration.listen_addr", "praefect.listen_addr",
                "praefect.configuration.listen_addr"):
        la = I.v(key)
        if la and is_network_bind(la):
            ff.append(I.f("OGL-043", key))
    mm_on = tb(I.v("mattermost.enable")) is True or bool(I.v("mattermost_external_url"))
    if mm_on:
        risky = [k for k in ("mattermost.team_enable_open_server", "mattermost.email_enable_sign_up_with_email",
                             "mattermost.team_enable_user_creation", "mattermost.service_enable_insecure_outgoing_connections")
                 if tb(I.v(k)) is True]
        if risky:
            ff.append(I.f("OGL-044", risky[0], ", ".join(rbk(k) + " = true" for k in risky)))
        else:
            ff.append(I.f("OGL-044", "mattermost.enable" if I.has("mattermost.enable") else "mattermost_external_url",
                          "embedded Mattermost enabled with defaults", severity="low"))
    if CONFIG.get("check_sshd", True):
        for p in I.files["sshd"]:
            txt = I._read(p)
            if txt is None:
                continue
            val = None
            ln = 0
            for i, line in enumerate(txt.splitlines(), 1):
                m = re.match(r"^\s*PasswordAuthentication\s+(\S+)", line, re.I)
                if m and val is None:
                    val, ln = m.group(1).lower(), i
                if re.match(r"^\s*Match\s", line, re.I):
                    break
            if val == "yes":
                sp = I.v("gitlab_rails.gitlab_shell_ssh_port")
                ff.append(finding("OGL-045", file=I.ctx.display(p), line=ln,
                                  evidence="PasswordAuthentication yes" + (" (gitlab_shell_ssh_port " + str(sp) + ")"
                                                                             if sp is not None else "")))
    return ff


_EXPORTERS: Tuple[str, ...] = ("node_exporter.listen_address", "redis_exporter.listen_address",
                               "postgres_exporter.listen_address", "gitlab_exporter.listen_address",
                               "pgbouncer_exporter.listen_address", "sidekiq.listen_address",
                               "gitlab_workhorse.prometheus_listen_addr", "gitaly.prometheus_listen_addr",
                               "gitaly.configuration.prometheus_listen_addr", "alertmanager.listen_address",
                               "puma.exporter_address", "gitlab_pages.metrics_address", "registry.debug_addr")


def check_monitor(I: Install) -> FL:
    ff: FL = []
    public = False
    if tb(I.v("grafana.enable")) is True:
        ff.append(I.f("OGL-046", "grafana.enable"))
    pl = I.v("prometheus.listen_address")
    if pl and is_network_bind(pl):
        public = True
        ff.append(I.f("OGL-047", "prometheus.listen_address"))
    wl = I.v("gitlab_rails.monitoring_whitelist")
    if open_cidr(wl):
        public = True
        ff.append(I.f("OGL-048", "gitlab_rails.monitoring_whitelist"))
    for key in _EXPORTERS:
        if key == "registry.debug_addr":
            continue
        la = I.v(key)
        if la and is_network_bind(la) and is_any_addr(la):
            public = True
    if tb(I.v("gitlab_rails.usage_ping_enabled")) is True:
        ff.append(I.f("OGL-049", "gitlab_rails.usage_ping_enabled"))
    pm = I.v("prometheus_monitoring.enable")
    if public and tb(pm) is not False and (I.files["rb"] or I.files["showcfg"]):
        ff.append(I.f("OGL-050", "prometheus_monitoring.enable" if I.has("prometheus_monitoring.enable") else
                      "prometheus.listen_address",
                      "prometheus_monitoring['enable'] = " + (short(pm) if pm is not None else "true (default)") +
                      " with public scrape endpoint(s)"))
    return ff


def check_database(I: Install) -> FL:
    ff: FL = []
    pla = I.v("postgresql.listen_address")
    pg_net = bool(pla) and any(is_network_bind(x) for x in as_list(pla))
    if pla and any(is_any_addr(x) for x in as_list(pla)):
        ff.append(I.f("OGL-051", "postgresql.listen_address"))
    trust = [c for c in as_list(I.v("postgresql.trust_auth_cidr_addresses"))
             if not str(c).startswith(("127.", "::1", "localhost"))]
    if trust:
        ff.append(I.f("OGL-052", "postgresql.trust_auth_cidr_addresses",
                      "trust_auth_cidr_addresses " + ", ".join(map(str, trust))))
    if pg_net and tb(I.v("postgresql.ssl")) is False:
        ff.append(I.f("OGL-053", "postgresql.ssl"))
    dbh = I.v("gitlab_rails.db_host")
    if dbh and is_network_bind(dbh):
        mode = str(I.v("gitlab_rails.db_sslmode", "") or "").lower()
        if mode in ("", "disable", "allow", "prefer"):
            ff.append(I.f("OGL-054", "gitlab_rails.db_sslmode" if I.has("gitlab_rails.db_sslmode") else "gitlab_rails.db_host",
                          "db_host " + str(dbh) + ", db_sslmode " + (mode or "unset (prefer)")))
    rb = I.v("redis.bind")
    if rb and any(is_network_bind(x) for x in as_list(rb)):
        if not I.v("redis.password"):
            ff.append(I.f("OGL-055", "redis.bind", "redis['bind'] = " + short(rb) + ", no redis['password']"))
    return ff


def check_geo(I: Install) -> FL:
    ff: FL = []
    roles = [str(r) for r in as_list(I.v("roles"))]
    secondary = "geo_secondary_role" in roles or tb(I.v("geo_secondary_role.enable")) is True or \
        tb(I.v("geo_secondary.enable")) is True
    if not secondary:
        return ff
    rk = "roles" if "geo_secondary_role" in roles else ("geo_secondary_role.enable" if I.has("geo_secondary_role.enable")
                                                         else "geo_secondary.enable")
    ext = I.v("external_url")
    prim = I.v("gitlab_rails.geo_primary_url") or I.v("geo_secondary.primary_url")
    if url_scheme(ext) == "http" or (prim and url_scheme(prim) == "http"):
        ff.append(I.f("OGL-056", rk, "Geo secondary; external_url " + str(ext) + (", primary " + str(prim) if prim else "")))
    for key in ("geo_secondary.db_sslmode", "gitlab_rails.db_sslmode", "postgresql.sslmode", "geo_postgresql.sslmode"):
        val = str(I.v(key, "") or "").lower()
        if val in ("disable", "allow", "off", "false"):
            ff.append(I.f("OGL-057", key))
            break
    else:
        if tb(I.v("postgresql.ssl")) is False:
            ff.append(I.f("OGL-057", "postgresql.ssl"))
    return ff


def _rline(r: Dict[str, Any], sub: Optional[Dict[str, Any]], key: str) -> int:
    for d in (sub, r):
        if isinstance(d, dict):
            ln = (d.get("_lines") or {}).get(key)
            if ln:
                return int(ln)
    return int(r.get("_line", 0) or 0)


def check_runners(I: Install) -> FL:
    ff: FL = []
    for disp, data in I.runners:
        for r in data.get("runners", []):
            name = str(r.get("name", "runner"))
            lab = "[[runners]] '" + name + "'"
            ex = str(r.get("executor", "") or "").lower()
            url = r.get("url", "")
            if url and url_scheme(url) == "http":
                ff.append(finding("OGL-061", file=disp, line=_rline(r, None, "url"), evidence=lab + " url = " + str(url)))
            if ex == "shell":
                ff.append(finding("OGL-060", file=disp, line=_rline(r, None, "executor"), evidence=lab + " executor = shell"))
            for subname in ("docker", "kubernetes"):
                d = r.get(subname)
                if not isinstance(d, dict):
                    continue
                if tb(d.get("privileged")) is True:
                    ff.append(finding("OGL-058", file=disp, line=_rline(r, d, "privileged"),
                                      evidence=lab + " executor=" + (ex or subname) + " [runners." + subname + "] privileged = true"))
                vols = [str(v) for v in as_list(d.get("volumes"))]
                if any("docker.sock" in v for v in vols):
                    ff.append(finding("OGL-059", file=disp, line=_rline(r, d, "volumes"),
                                      evidence=lab + " volumes " + short([v for v in vols if "docker.sock" in v])))
                bad = [v for v in vols if "docker.sock" not in v and ":" in v and
                       v.split(":")[0].rstrip("/") in [m.rstrip("/") or "/" for m in _SENSITIVE_MOUNTS] + [""]]
                if bad:
                    ff.append(finding("OGL-065", file=disp, line=_rline(r, d, "volumes"), evidence=lab + " volumes " + short(bad)))
                host = str(d.get("host", "") or "")
                if host.startswith("tcp://") and tb(d.get("tls_verify")) is not True:
                    ff.append(finding("OGL-062", file=disp, line=_rline(r, d, "host"), evidence=lab + " host = " + host))
                caps = [str(c).upper().replace("CAP_", "") for c in as_list(d.get("cap_add"))]
                dang = [c for c in caps if c in _DANGEROUS_CAPS]
                if dang:
                    ff.append(finding("OGL-063", file=disp, line=_rline(r, d, "cap_add"), evidence=lab + " cap_add " + ", ".join(dang)))
                so = [str(x) for x in as_list(d.get("security_opt"))]
                if any("unconfined" in x for x in so):
                    ff.append(finding("OGL-064", file=disp, line=_rline(r, d, "security_opt"), evidence=lab + " security_opt " + short(so)))
    return ff


def check_backup(I: Install) -> FL:
    ff: FL = []
    if not (I.files["rb"] or I.files["yml"] or I.files["showcfg"]):
        return ff
    kt = I.v("gitlab_rails.backup_keep_time")
    if to_int(kt) == 0 or kt is None:
        ff.append(I.f("OGL-066", "gitlab_rails.backup_keep_time",
                      "backup_keep_time = " + ("0" if kt is not None else "unset (0 = keep forever)")))
    perm = to_int(I.v("gitlab_rails.backup_archive_permissions"))
    if perm is not None and perm & 0o044:
        ff.append(I.f("OGL-067", "gitlab_rails.backup_archive_permissions", "backup_archive_permissions = 0" + oct(perm)[2:]))
    return ff


def version_tuple(v: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", v or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def version_supported(v: str) -> Optional[bool]:
    t = version_tuple(v)
    if not t:
        return None
    lmaj, lmin = _GITLAB_LATEST
    # minor index on a 12-releases-per-major cadence (x.0 … x.11)
    idx = lambda a, b: a * 12 + b  # noqa: E731
    return idx(t[0], t[1]) >= idx(lmaj, lmin) - 2


def check_lifecycle(I: Install) -> FL:
    ff: FL = []
    if not I.version:
        return ff
    sup = version_supported(I.version)
    if sup is False:
        lmaj, lmin = _GITLAB_LATEST
        ff.append(finding("OGL-068", file=I.version_src, evidence="GitLab " + I.version + " (maintained: " +
                          str(lmaj) + "." + str(lmin - 2) + "+ as of this build)"))
    return ff


def check_hygiene(I: Install) -> FL:
    ff: FL = []
    seen: Set[str] = set()
    for key, disp, ln in I.top_keys:
        if key in OMNIBUS_KEYS or key in seen or key.endswith("_role"):
            continue
        seen.add(key)
        close = difflib.get_close_matches(key, sorted(OMNIBUS_KEYS), n=1, cutoff=0.82)
        if close:
            ff.append(finding("OGL-069", file=disp, line=ln, evidence=key + " → did you mean " + close[0] + "?"))
    for key, locs in I.assign_count.items():
        if len(locs) > 1 and len({l for _, l in locs}) > 1:
            ff.append(finding("OGL-070", file=locs[-1][0], line=locs[-1][1],
                              evidence=rbk(key) + " assigned " + str(len(locs)) + "× (lines " +
                              ", ".join(str(l) for _, l in locs) + ")"))
    for disp, ln, s in I.unparsed[:10]:
        ff.append(finding("OGL-074", file=disp, line=ln, evidence=_mask_stmt(s)))
    return ff


def _mask_stmt(s: str) -> str:
    """Mask quoted values in a raw statement if the line looks secret-bearing."""
    if _SECRETISH_RE.search(s) and not CONFIG.get("show_secrets"):
        return re.sub(r"(['\"])([^'\"]{3,})\1", lambda m: m.group(1) + mask_secret(m.group(2)) + m.group(1), s)
    return s


def install_summary(I: Install) -> Dict[str, Any]:
    tfa, _ = _two_factor_enforced(I)
    s: Dict[str, Any] = {"role": "GitLab " + ("Geo secondary" if "geo_secondary_role" in [str(r) for r in as_list(I.v("roles"))]
                                              else "node")}
    s["external_url"] = I.v("external_url") or "unset"
    s["version"] = I.version or "unknown"
    s["signup"] = {True: "enabled", False: "disabled", None: "default"}[tb(I.v("gitlab_rails.gitlab_signup_enabled"))]
    s["2fa_enforced"] = {True: "yes", False: "no", None: "not configured"}[tfa]
    s["ldap"] = str(len(_ldap_servers(I))) + " server(s)" if _ldap_servers(I) else "none"
    s["omniauth"] = ", ".join(str(p.get("name")) for p in _providers(I)) or "none"
    s["registry"] = str(I.v("registry_external_url") or ("enabled" if tb(I.v("gitlab_rails.registry_enabled")) else "off"))
    s["runners"] = str(sum(len(d.get("runners", [])) for _, d in I.runners))
    s["files"] = ", ".join(k + "=" + str(len(v)) for k, v in I.files.items() if v)
    return s


_CHECKS: List[Tuple[str, Any]] = [("urls", check_urls), ("nginx", check_nginx_rb), ("nginx-rendered", check_nginx_rendered),
    ("auth", check_auth), ("sso", check_sso), ("ldap", check_ldap), ("secrets", check_secrets),
    ("perms", check_perms), ("registry", check_registry), ("services", check_services),
    ("monitor", check_monitor), ("database", check_database), ("geo", check_geo),
    ("runner", check_runners), ("backup", check_backup), ("lifecycle", check_lifecycle), ("hygiene", check_hygiene),]
