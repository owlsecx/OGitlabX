from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG
from .discovery import audit_targets, discover, merge_results
from .hardened_templates import HARDENED_TEMPLATES
from .knowledge_base import _GITLAB_LATEST
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, render_result
from .rule_catalogue_id_metadata_cwe_mitre_att_ck_mapping import RULES
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

_DEMO_SECRETS: List[str] = [
    "R00tPassw0rd-Demo!", "GR1348941DemoRegTokenXYZ", "oidc-Cl1entSecret-demo-7788", "LdapB1ndPassw0rd-demo",
    "SmtpPassw0rd-demo-123", "DbPassw0rd-demo-456", "RedisPassw0rd-demo-789",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYDEMOKEY", "GitalyT0kenDemo-3344", "ShellSecretT0kenDemo-5566", "glrt-DemoRunnerTokenAAAA1111",
    "RunnerEnvT0ken-demo-2211", "glrt-DemoShellToken22223333", "SecretsJsonKeyBaseDemo-0001",]


_DEMO_RB_WEAK = """# OGitlabX demo — deliberately insecure /etc/gitlab/gitlab.rb
external_url 'http://gitlab.demo.local'
registry_external_url 'http://registry.demo.local'
pages_external_url "http://pages.demo.local"
mattermost_external_url 'http://mm.demo.local'
nginx['ssl_protocols'] = 'TLSv1 TLSv1.1 TLSv1.2'
nginx['ssl_ciphers'] = 'RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256'
nginx['real_ip_trusted_addresses'] = ['0.0.0.0/0']
gitlab_rails['gitlab_signup_enabled'] = true
gitlab_rails['password_authentication_enabled_for_web'] = true
gitlab_rails['require_two_factor_authentication'] = false
gitlab_rails['gitlab_default_can_create_group'] = true
gitlab_rails['initial_root_password'] = 'R00tPassw0rd-Demo!'
gitlab_rails['initial_shared_runners_registration_token'] = 'GR1348941DemoRegTokenXYZ'
gitlab_rails['rack_attack_git_basic_auth'] = { 'enabled' => false }
gitlab_rails['omniauth_enabled'] = true
gitlab_rails['omniauth_allow_single_sign_on'] = true
gitlab_rails['omniauth_block_auto_created_users'] = false
gitlab_rails['omniauth_auto_link_user'] = ['saml']
gitlab_rails['omniauth_providers'] = [
  {
    name: "saml",
    label: "Corp SSO",
    args: {
      assertion_consumer_service_url: "http://gitlab.demo.local/users/auth/saml/callback",
      idp_sso_target_url: "http://idp.demo.corp/sso",
      issuer: "gitlab",
      name_identifier_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
    }
  },
  {
    "name" => "openid_connect",
    "label" => "OIDC",
    "args" => {
      "name" => "openid_connect", "pkce" => false, "issuer" => "https://idp.demo.corp",
      "client_options" => { "identifier" => "gitlab", "secret" => "oidc-Cl1entSecret-demo-7788" }
    }
  }
]
gitlab_rails['ldap_enabled'] = true
gitlab_rails['ldap_servers'] = YAML.load <<-'EOS'
  main:
    label: 'Corp LDAP'
    host: 'ldap.demo.corp'
    port: 389
    uid: 'sAMAccountName'
    bind_dn: 'CN=svc-gitlab,OU=svc,DC=demo,DC=corp'
    password: 'LdapB1ndPassw0rd-demo'
    encryption: 'plain'
    verify_certificates: false
    allow_username_or_email_login: true
    base: 'DC=demo,DC=corp'
EOS
gitlab_rails['smtp_enable'] = true
gitlab_rails['smtp_port'] = 587
gitlab_rails['smtp_password'] = "SmtpPassw0rd-demo-123"
gitlab_rails['smtp_openssl_verify_mode'] = 'none'
gitlab_rails['db_host'] = '10.0.5.20'
gitlab_rails['db_password'] = 'DbPassw0rd-demo-456'
gitlab_rails['db_sslmode'] = 'disable'
gitlab_rails['redis_password'] = 'RedisPassw0rd-demo-789'
gitlab_rails['backup_keep_time'] = 0
gitlab_rails['backup_archive_permissions'] = 0644
gitlab_rails['backup_upload_connection'] = {
  'provider' => 'AWS',
  'region' => 'eu-west-1',
  'aws_access_key_id' => 'AKIADEMOACCESSKEY01',
  'aws_secret_access_key' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYDEMOKEY'
}
gitlab_rails['backup_upload_remote_directory'] = 'gitlab-backups'
gitlab_rails['monitoring_whitelist'] = ['0.0.0.0/0']
gitlab_rails['usage_ping_enabled'] = true
gitlab_rails['gitlab_shell_ssh_port'] = 22
registry['anonymous_pull_enabled'] = true
gitaly['configuration'] = { listen_addr: '0.0.0.0:8075', auth: { token: 'GitalyT0kenDemo-3344' } }
gitlab_shell['secret_token'] = 'ShellSecretT0kenDemo-5566'
mattermost['enable'] = true
mattermost['team_enable_open_server'] = true
grafana['enable'] = true
prometheus_monitoring['enable'] = true
prometheus['listen_address'] = '0.0.0.0:9090'
postgresql['listen_address'] = '*'
postgresql['trust_auth_cidr_addresses'] = %w(127.0.0.1/32 10.0.0.0/8)
postgresql['trust_auth_cidr_addresses'] = ['127.0.0.1/32', '10.0.0.0/8']
postgresql['ssl'] = 'off'
redis['bind'] = '0.0.0.0'
gitlab_rais['gitlab_email_enabled'] = true
gitlab_rails['gitlab_signup_enabled'] = true
"""


_DEMO_RB_HTTPS_WEAK = """# OGitlabX demo — HTTPS node with weak TLS posture
external_url 'https://gitlab-tls.demo.local'
letsencrypt['enable'] = false
nginx['redirect_http_to_https'] = false
nginx['hsts_max_age'] = 0
gitlab_rails['gitlab_signup_enabled'] = false
gitlab_rails['require_two_factor_authentication'] = true
gitlab_rails['backup_keep_time'] = 604800
"""


_DEMO_NGINX_WEAK = """upstream gitlab-workhorse {
  server unix:/var/opt/gitlab/gitlab-workhorse/sockets/socket;
}
server {
  listen *:80;
  server_name gitlab.demo.local;
  ssl_protocols TLSv1 TLSv1.1;
  location / {
    proxy_pass http://gitlab-workhorse;
  }
}
"""


_DEMO_NGINX_HARD = """server {
  listen *:80;
  server_name gitlab.example.com;
  server_tokens off;
  location / {
    return 301 https://gitlab.example.com:443$request_uri;
  }
}
server {
  listen *:443 ssl;
  server_name gitlab.example.com;
  server_tokens off;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
  location / {
    proxy_pass http://gitlab-workhorse;
  }
}
"""


_DEMO_RUNNER_WEAK = """# OGitlabX demo — insecure GitLab Runner
concurrent = 4
listen_address = "0.0.0.0:9252"

[[runners]]
  name = "shared-docker"
  url = "http://gitlab.demo.local/"
  token = "glrt-DemoRunnerTokenAAAA1111"
  executor = "docker"
  environment = ["DEPLOY_TOKEN=RunnerEnvT0ken-demo-2211", "LANG=C"]
  [runners.docker]
    image = "alpine:3.20"
    privileged = true
    volumes = ["/var/run/docker.sock:/var/run/docker.sock", "/etc:/host-etc", "/cache"]
    cap_add = ["SYS_ADMIN"]
    network_mode = "host"
    security_opt = ["seccomp:unconfined"]
    host = "tcp://10.0.5.30:2375"
    tls_verify = false

[[runners]]
  name = "legacy-shell"
  url = "https://gitlab.demo.local/"
  token = "glrt-DemoShellToken22223333"
  executor = "shell"
"""


_DEMO_SHOWCFG_WEAK = json.dumps({"gitlab": {"external-url": "http://geo2.demo.local", "nginx": {"enable": False},
        "puma": {"listen": "0.0.0.0", "port": 8080},
        "gitlab-rails": {"geo_primary_url": "http://gitlab.demo.local", "db_sslmode": "disable",
                         "gitlab_signup_enabled": False, "usage_ping_enabled": False},
        "geo-secondary": {"enable": True},}, "roles": ["geo_secondary_role"], "postgresql": {"ssl": "off"},}, indent=2)


_DEMO_YML_WEAK = """# OGitlabX demo — source install config/gitlab.yml
production: &base
  gitlab:
    host: src.demo.local
    port: 80
    https: false
    signup_enabled: true
  omniauth:
    enabled: true
    allow_single_sign_on: ["github", "saml"]
    block_auto_created_users: false
  ldap:
    enabled: true
    servers:
      main:
        label: 'LDAP'
        host: 'ldap.demo.corp'
        port: 389
        encryption: 'plain'
        verify_certificates: false
  backup:
    keep_time: 0
"""


_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {"root": [
        ("OGL-001", "external_url http://"), ("OGL-005", "registry over http"), ("OGL-006", "Pages HTTP only"),
        ("OGL-007", "Mattermost http"), ("OGL-008", "TLSv1/1.1 in ssl_protocols"), ("OGL-009", "RC4 / 3DES ciphers"),
        ("OGL-011", "rendered vhost plain :80"), ("OGL-012", "rendered legacy TLS"), ("OGL-013", "real_ip 0.0.0.0/0"),
        ("OGL-014", "signup enabled"), ("OGL-015", "password login, 2FA off"),
        ("OGL-016", "default_can_create_group"), ("OGL-017", "initial root password"),
        ("OGL-018", "runner registration token"), ("OGL-019", "rack attack off"),
        ("OGL-020", "omniauth_allow_single_sign_on true"), ("OGL-021", "auto-created users active"),
        ("OGL-022", "auto link"), ("OGL-024", "SAML without idp_cert"), ("OGL-025", "SAML over http"),
        ("OGL-026", "OIDC secret inline"), ("OGL-027", "LDAP verify_certificates false"), ("OGL-028", "LDAP plain"),
        ("OGL-029", "LDAP bind password"), ("OGL-030", "smtp_password plaintext"), ("OGL-031", "db_password"),
        ("OGL-032", "redis password"), ("OGL-033", "S3 backup keys"), ("OGL-034", "shell secret / gitaly token"),
        ("OGL-035", "SMTP verify none"), ("OGL-036", "secrets file 0644"), ("OGL-038", "gitlab.rb world-readable"),
        ("OGL-039", "gitlab.rb group-writable"), ("OGL-040", "config.toml 0644"),
        ("OGL-041", "registry anonymous pull"), ("OGL-043", "gitaly tcp"), ("OGL-044", "mattermost open server"),
        ("OGL-045", "sshd passwords"), ("OGL-046", "grafana legacy"), ("OGL-047", "prometheus 0.0.0.0"),
        ("OGL-048", "monitoring whitelist 0.0.0.0/0"), ("OGL-049", "usage ping"), ("OGL-050", "public scrape"),
        ("OGL-051", "postgres listen *"), ("OGL-052", "trust 10.0.0.0/8"), ("OGL-053", "postgres ssl off"),
        ("OGL-054", "remote DB sslmode disable"), ("OGL-055", "redis 0.0.0.0 no password"),
        ("OGL-058", "privileged runner"), ("OGL-059", "docker.sock"), ("OGL-060", "shell executor"),
        ("OGL-061", "runner http url"), ("OGL-062", "docker tcp no TLS"), ("OGL-063", "cap_add SYS_ADMIN"),
        ("OGL-064", "seccomp unconfined"), ("OGL-065", "/etc mounted"), ("OGL-066", "backup_keep_time 0"),
        ("OGL-067", "archives 0644"), ("OGL-068", "GitLab 16.11 EOL"), ("OGL-069", "typo gitlab_rais"),
        ("OGL-070", "duplicate assignment"),], "https": [
        ("OGL-002", "redirect_http_to_https false"), ("OGL-003", "LE off, no certificate"),
        ("OGL-010", "hsts_max_age 0"), ("OGL-075", "https recognised"),], "showcfg": [
        ("OGL-001", "show-config http external URL"), ("OGL-042", "Puma exposed, NGINX off"),
        ("OGL-056", "Geo secondary over http"), ("OGL-057", "Geo DB sslmode disable"),], "yml": [
        ("OGL-001", "gitlab.yml https: false"), ("OGL-014", "gitlab.yml signup"),
        ("OGL-020", "allow_single_sign_on github"), ("OGL-021", "auto-created not blocked"),
        ("OGL-027", "gitlab.yml LDAP verify off"), ("OGL-028", "gitlab.yml LDAP plain"),],}


_DEMO_EXPECT_PASS: List[str] = ["OGL-075", "OGL-076", "OGL-077", "OGL-078"]


def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)


def _demo_tree(base: Path, weak: bool) -> None:
    if weak:
        _demo_write(base / "etc/gitlab/gitlab.rb", _DEMO_RB_WEAK, 0o664)
        _demo_write(base / "etc/gitlab/gitlab-secrets.json",
                    '{"gitlab_rails": {"secret_key_base": "SecretsJsonKeyBaseDemo-0001"}}\n', 0o644)
        _demo_write(base / "var/opt/gitlab/nginx/conf/gitlab-http.conf", _DEMO_NGINX_WEAK, 0o644)
        _demo_write(base / "etc/gitlab-runner/config.toml", _DEMO_RUNNER_WEAK, 0o644)
        _demo_write(base / "opt/gitlab/version-manifest.txt", "gitlab-ee 16.11.10\n", 0o644)
        _demo_write(base / "etc/ssh/sshd_config", "Port 22\nPasswordAuthentication yes\n", 0o644)
    else:
        _demo_write(base / "etc/gitlab/gitlab.rb", HARDENED_TEMPLATES["gitlab"][1], 0o600)
        _demo_write(base / "etc/gitlab/gitlab-secrets.json", '{"gitlab_rails": {}}\n', 0o600)
        _demo_write(base / "var/opt/gitlab/nginx/conf/gitlab-http.conf", _DEMO_NGINX_HARD, 0o644)
        _demo_write(base / "etc/gitlab-runner/config.toml", HARDENED_TEMPLATES["runner"][1], 0o600)
        _demo_write(base / "opt/gitlab/version-manifest.txt", "gitlab-ee " +
                    ".".join(map(str, _GITLAB_LATEST)) + ".0\n", 0o644)
        _demo_write(base / "etc/ssh/sshd_config", "Port 22\nPasswordAuthentication no\n", 0o644)
    for d in ("etc/gitlab", "etc/gitlab-runner"):
        os.chmod(base / d, 0o755)


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ogitlabx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        weak_root, hard_root = tmp / "weak-root", tmp / "hard-root"
        _demo_tree(weak_root, True)
        _demo_tree(hard_root, False)
        extra = tmp / "files"
        https_rb = _demo_write(extra / "https" / "gitlab.rb", _DEMO_RB_HTTPS_WEAK, 0o600)
        show = _demo_write(extra / "geo2-show-config.json", _DEMO_SHOWCFG_WEAK, 0o600)
        yml = _demo_write(extra / "src" / "gitlab.yml", _DEMO_YML_WEAK, 0o600)
        cw, ch = Ctx(str(weak_root)), Ctx(str(hard_root))
        res: Dict[str, Dict[str, Any]] = {"root": audit_targets(discover(cw.root or weak_root), cw),
            "https": audit_targets({"rb": [https_rb]}, Ctx(None), "demo:https-node"),
            "showcfg": audit_targets({"showcfg": [show]}, Ctx(None), "demo:geo2-show-config"),
            "yml": audit_targets({"yml": [yml]}, Ctx(None), "demo:source-gitlab.yml"),}
        res_h = audit_targets(discover(ch.root or hard_root), ch)
        res_w = merge_results(list(res.values()))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            rep = res[key]["reports"][0] if res[key]["reports"] else None
            _demo_check(rep, exp, missed)
            if key == "root" and rep and rep["score"]["grade"] not in ("E", "F"):
                err("weak root graded " + rep["score"]["grade"] + " (expected E/F)")
                missed.append("grade-root")
        section("hardened tree (gitlab.rb + nginx + runner + secrets)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened tree: no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, rr in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(rr)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened tree clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
