from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .finding_model import CATEGORIES
from .knowledge_base import _GITLAB_LATEST
from .rule_catalogue_id_metadata_cwe_mitre_att_ck_mapping import RULES

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "gitlab": ("gitlab-hardened.rb", """# ── OGitlabX hardened baseline — /etc/gitlab/gitlab.rb (Omnibus 17+/18+/19+) ──
# chown root:root /etc/gitlab/gitlab.rb && chmod 0600 /etc/gitlab/gitlab.rb
# chmod 0600 /etc/gitlab/gitlab-secrets.json   (never commit / share it)
external_url 'https://gitlab.example.com'
registry_external_url 'https://registry.example.com'
letsencrypt['enable'] = true
nginx['redirect_http_to_https'] = true
nginx['ssl_protocols'] = 'TLSv1.2 TLSv1.3'
nginx['hsts_max_age'] = 63072000
nginx['hsts_include_subdomains'] = false
registry_nginx['redirect_http_to_https'] = true
gitlab_rails['gitlab_signup_enabled'] = false
gitlab_rails['require_two_factor_authentication'] = true
gitlab_rails['two_factor_grace_period'] = 24
gitlab_rails['gitlab_default_can_create_group'] = false
gitlab_rails['gitlab_username_changing_enabled'] = false
gitlab_rails['session_expire_delay'] = 10080
gitlab_rails['password_authentication_enabled_for_git'] = false
gitlab_rails['display_initial_root_password'] = false
gitlab_rails['store_initial_root_password'] = false
gitlab_rails['rack_attack_git_basic_auth'] = {
  'enabled' => true, 'ip_whitelist' => ['127.0.0.1'], 'maxretry' => 10, 'findtime' => 60, 'bantime' => 3600
}
gitlab_rails['omniauth_enabled'] = true
gitlab_rails['omniauth_allow_single_sign_on'] = ['saml']
gitlab_rails['omniauth_block_auto_created_users'] = true
gitlab_rails['omniauth_auto_link_user'] = false
gitlab_rails['omniauth_providers'] = [
  {
    name: 'saml',
    label: 'Corporate SSO',
    args: {
      assertion_consumer_service_url: 'https://gitlab.example.com/users/auth/saml/callback',
      idp_cert: ENV['SAML_IDP_CERT'],
      idp_sso_target_url: 'https://idp.example.com/sso/saml',
      issuer: 'https://gitlab.example.com',
      name_identifier_format: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'
    }
  }
]
gitlab_rails['ldap_enabled'] = true
gitlab_rails['ldap_servers'] = YAML.load <<-'EOS'
  main:
    label: 'Corporate LDAP'
    host: 'ldap.example.com'
    port: 636
    uid: 'sAMAccountName'
    bind_dn: 'CN=svc-gitlab,OU=Service,DC=example,DC=com'
    password: <%= ENV['LDAP_BIND_PASSWORD'] %>
    encryption: 'simple_tls'
    verify_certificates: true
    allow_username_or_email_login: false
    block_auto_created_users: true
    base: 'DC=example,DC=com'
    user_filter: '(memberOf=CN=gitlab-users,OU=Groups,DC=example,DC=com)'
EOS
gitlab_rails['smtp_enable'] = true
gitlab_rails['smtp_address'] = 'smtp.example.com'
gitlab_rails['smtp_user_name'] = 'gitlab@example.com'
gitlab_rails['smtp_password'] = ENV['SMTP_PASSWORD']
gitlab_rails['smtp_enable_starttls_auto'] = true
gitlab_rails['smtp_openssl_verify_mode'] = 'peer'
gitlab_rails['backup_path'] = '/var/opt/gitlab/backups'
gitlab_rails['backup_keep_time'] = 604800
gitlab_rails['backup_archive_permissions'] = 0600
gitlab_rails['backup_upload_connection'] = {
  'provider' => 'AWS', 'region' => 'eu-central-1', 'use_iam_profile' => true
}
gitlab_rails['backup_upload_remote_directory'] = 'gitlab-backups'
gitlab_rails['backup_upload_storage_options'] = { 'server_side_encryption' => 'aws:kms' }
registry['debug_addr'] = 'localhost:5001'
registry['log_level'] = 'info'
gitlab_rails['monitoring_whitelist'] = ['127.0.0.0/8', '::1/128']
gitlab_rails['usage_ping_enabled'] = false
prometheus['listen_address'] = 'localhost:9090'
node_exporter['listen_address'] = 'localhost:9100'
postgresql['listen_address'] = nil
redis['bind'] = '127.0.0.1'
"""),
    "runner": ("config-hardened.toml", """# ── OGitlabX hardened baseline — /etc/gitlab-runner/config.toml ──
# chmod 0600 /etc/gitlab-runner/config.toml
concurrent = 4
check_interval = 3
listen_address = "127.0.0.1:9252"

[[runners]]
  name = "docker-isolated"
  url = "https://gitlab.example.com/"
  token = "<glrt- runner authentication token — set by gitlab-runner register>"
  executor = "docker"
  [runners.docker]
    image = "alpine:3.20"
    privileged = false
    disable_entrypoint_overwrite = true
    oom_kill_disable = false
    volumes = ["/cache"]
    pull_policy = ["always"]
    allowed_pull_policies = ["always"]
"""),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("gitlab", "runner"))


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OGL-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]), "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    if rid == "OGL-068":
        L.append("")
        L.append("  Baseline: latest " + ".".join(map(str, _GITLAB_LATEST)) + " → maintained = latest and two previous minors.")
    return "\n".join(L)
