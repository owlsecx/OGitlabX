from __future__ import annotations

from typing import Dict, Tuple

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}


RULES: Dict[str, Dict[str, str]] = dict([
    # ── External URLs / certificates ───────────────────────────
    _rule('OGL-001', 'url', 'high', 'external_url uses plain http://', 'CWE-319', 'T1557',
          'The instance URL is http://. Session cookies, personal access tokens, Git-over-HTTP credentials and OAuth '
          'codes cross the network in clear text and can be sniffed or rewritten by anyone on path.',
          "Set external_url 'https://gitlab.example.com' and run gitlab-ctl reconfigure; Omnibus then enables TLS on the "
          "bundled NGINX (Let's Encrypt or your own certificate)."),
    _rule('OGL-002', 'url', 'medium', 'HTTP→HTTPS redirect disabled', 'CWE-319', 'T1557',
          "nginx['redirect_http_to_https'] is false on an HTTPS instance. Port 80 keeps serving the application, so users "
          'following old links or typing the host name stay on plain HTTP (SSL stripping).',
          "Set nginx['redirect_http_to_https'] = true (default for https external_url) and enable HSTS."),
    _rule('OGL-003', 'url', 'medium', "Let's Encrypt disabled and no trusted certificate configured", 'CWE-295', 'T1557',
          "letsencrypt['enable'] is false but no nginx['ssl_certificate'] / ssl_certificate_key is set, so Omnibus falls "
          'back to /etc/gitlab/ssl/<host>.crt, frequently a self-signed or expired placeholder that trains users and Git '
          'clients to ignore certificate warnings.',
          "Either enable letsencrypt['enable'] = true or install a CA-signed chain and point nginx['ssl_certificate'] / "
          "nginx['ssl_certificate_key'] at it."),
    _rule('OGL-004', 'url', 'medium', 'Self-signed / snakeoil certificate referenced', 'CWE-295', 'T1557',
          'The configured certificate path looks like a self-signed or distribution snakeoil certificate. Clients must '
          'disable verification (GIT_SSL_NO_VERIFY, runner tls-skip-verify) to connect.',
          'Replace with a certificate from a public or internal CA trusted by all clients and runners.'),
    _rule('OGL-005', 'url', 'high', 'registry_external_url uses plain http://', 'CWE-319', 'T1557',
          'The container registry is published over HTTP. docker login sends credentials and JWTs in clear text and '
          'images can be tampered with in transit (docker clients must be set to insecure-registries).',
          "Use registry_external_url 'https://registry.example.com' with a valid certificate."),
    _rule('OGL-006', 'url', 'medium', 'GitLab Pages served over HTTP only', 'CWE-319', 'T1557',
          'pages_external_url is http://. Pages sites (and the Pages access-control OAuth flow) are delivered without '
          'TLS, allowing content injection and session theft for private Pages.',
          "Set pages_external_url 'https://pages.example.com' with a wildcard certificate and "
          "pages_nginx['redirect_http_to_https'] = true."),
    _rule('OGL-007', 'url', 'medium', 'mattermost_external_url uses plain http://', 'CWE-319', 'T1557',
          'Embedded Mattermost is reachable over HTTP; chat sessions and GitLab SSO tokens are exposed.',
          "Use mattermost_external_url 'https://…' or remove the embedded Mattermost."),
    # ── NGINX ──────────────────────────────────────────────────
    _rule('OGL-008', 'nginx', 'high', 'NGINX allows legacy TLS / SSL protocols', 'CWE-326', 'T1557',
          "nginx['ssl_protocols'] enables SSLv3, TLSv1 or TLSv1.1, which are deprecated (RFC 8996) and vulnerable to "
          'downgrade and BEAST/POODLE-class attacks.',
          "nginx['ssl_protocols'] = 'TLSv1.2 TLSv1.3'"),
    _rule('OGL-009', 'nginx', 'medium', 'NGINX cipher list contains weak suites', 'CWE-327', 'T1557',
          'The ssl_ciphers string enables NULL, EXPORT, RC4, DES/3DES, MD5 or anonymous suites.',
          "Use the Omnibus default or Mozilla 'intermediate': nginx['ssl_ciphers'] = "
          "'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384'"),
    _rule('OGL-010', 'nginx', 'low', 'HSTS disabled', 'CWE-319', 'T1557',
          "nginx['hsts_max_age'] is 0, so browsers never pin the instance to HTTPS.",
          "nginx['hsts_max_age'] = 63072000; nginx['hsts_include_subdomains'] = true (after testing)."),
    _rule('OGL-011', 'nginx', 'medium', 'Rendered vhost serves plain HTTP without redirect', 'CWE-319', 'T1557',
          'A rendered gitlab-*.conf listens on port 80 with no ssl listener and no return 301 to https, so the '
          'application (or registry / pages) is reachable unencrypted.',
          'Switch the corresponding *_external_url to https:// and re-run gitlab-ctl reconfigure; never hand-edit '
          '/var/opt/gitlab/nginx/conf (it is regenerated).'),
    _rule('OGL-012', 'nginx', 'high', 'Rendered NGINX config enables legacy TLS', 'CWE-326', 'T1557',
          'The rendered NGINX configuration under /var/opt/gitlab/nginx/conf lists SSLv3 / TLSv1 / TLSv1.1 in '
          'ssl_protocols (possibly from a custom include or a stale manual edit).',
          "Set nginx['ssl_protocols'] = 'TLSv1.2 TLSv1.3' and reconfigure; drop manual edits."),
    _rule('OGL-013', 'nginx', 'medium', 'NGINX trusts X-Forwarded-For from any address', 'CWE-348', 'T1090',
          "nginx['real_ip_trusted_addresses'] contains 0.0.0.0/0 or ::/0. Any client can spoof its source IP, defeating "
          'rate limiting, IP restrictions and audit attribution.',
          "Limit nginx['real_ip_trusted_addresses'] to the actual load balancer CIDRs."),
    # ── Authentication ─────────────────────────────────────────
    _rule('OGL-014', 'auth', 'high', 'Public sign-up enabled', 'CWE-284', 'T1136',
          "gitlab_rails['gitlab_signup_enabled'] is true. Anyone who can reach the instance can create an account, see "
          'internal projects, consume shared runners (crypto-mining) and probe for vulnerabilities.',
          "Set gitlab_rails['gitlab_signup_enabled'] = false (or enable admin approval and domain allow-lists in Admin > "
          'Settings > Sign-up restrictions).'),
    _rule('OGL-015', 'auth', 'medium', 'Web password login without enforced 2FA', 'CWE-308', 'T1110',
          'Password authentication for the web UI is enabled and two-factor authentication is not enforced instance-wide, '
          'leaving accounts exposed to credential stuffing and phishing.',
          "Enforce 2FA (gitlab_rails['require_two_factor_authentication'] = true or Admin > Settings > Sign-in "
          "restrictions) or disable gitlab_rails['password_authentication_enabled_for_web'] in favour of SSO."),
    _rule('OGL-016', 'auth', 'medium', 'Every user may create top-level groups', 'CWE-269', 'T1078',
          "gitlab_rails['gitlab_default_can_create_group'] is true; all (including self-registered) users can create "
          'groups, publish public projects and hoard runners / storage.',
          "gitlab_rails['gitlab_default_can_create_group'] = false and grant can_create_group per user."),
    _rule('OGL-017', 'auth', 'critical', 'Initial root password stored in gitlab.rb', 'CWE-798', 'T1552.001',
          "gitlab_rails['initial_root_password'] contains a clear-text administrator password. It persists in backups and "
          'configuration management long after first boot.',
          'Remove the line after installation, rotate the root password and use GITLAB_ROOT_PASSWORD only for the first '
          'reconfigure.'),
    _rule('OGL-018', 'auth', 'high', 'Runner registration token stored in gitlab.rb', 'CWE-798', 'T1552.001',
          "gitlab_rails['initial_shared_runners_registration_token'] is set in clear text; whoever reads it can attach "
          'rogue runners and receive CI jobs including their secrets.',
          'Remove the setting, reset the token, and migrate to runner authentication tokens (glrt-) created in the UI.'),
    _rule('OGL-019', 'auth', 'low', 'Rack Attack Git basic-auth throttling disabled', 'CWE-307', 'T1110',
          "gitlab_rails['rack_attack_git_basic_auth']['enabled'] is false; brute force of Git HTTP credentials is not "
          'throttled.',
          "gitlab_rails['rack_attack_git_basic_auth'] = { 'enabled' => true, 'maxretry' => 10, 'findtime' => 60, "
          "'bantime' => 3600 }"),
    # ── OmniAuth / SAML / OIDC ─────────────────────────────────
    _rule('OGL-020', 'sso', 'high', 'OmniAuth single sign-on auto-creates accounts', 'CWE-287', 'T1078',
          "gitlab_rails['omniauth_allow_single_sign_on'] is true (all providers) or lists public providers (github, "
          'google_oauth2, gitlab, bitbucket …). Any person with an account at that provider gets a GitLab account on '
          'first login.',
          "Restrict omniauth_allow_single_sign_on to your corporate IdP only, e.g. ['saml'], and keep "
          'omniauth_block_auto_created_users = true.'),
    _rule('OGL-021', 'sso', 'medium', 'Auto-created SSO users are not blocked', 'CWE-284', 'T1136',
          'omniauth_block_auto_created_users is false while single sign-on account creation is allowed; new accounts are '
          'immediately active without admin approval.',
          "gitlab_rails['omniauth_block_auto_created_users'] = true (default)."),
    _rule('OGL-022', 'sso', 'medium', 'OmniAuth auto-links accounts by e-mail', 'CWE-287', 'T1078',
          "gitlab_rails['omniauth_auto_link_user'] is enabled; an attacker controlling an identity with a matching e-mail "
          'at the provider can take over the existing GitLab account.',
          'Disable auto-link, or enable it only for an IdP that verifies e-mail ownership.'),
    _rule('OGL-023', 'sso', 'medium', 'OmniAuth logins bypass GitLab 2FA', 'CWE-308', 'T1556',
          "gitlab_rails['omniauth_allow_bypass_two_factor'] is set; SSO users skip GitLab 2FA, so MFA depends entirely on "
          'the IdP.',
          'Set it to false unless the listed IdPs enforce MFA (and document it).'),
    _rule('OGL-024', 'sso', 'high', 'SAML provider without IdP certificate validation', 'CWE-347', 'T1606.002',
          'A SAML provider has neither idp_cert nor idp_cert_fingerprint, so signed assertions cannot be validated '
          '(forged SAML responses / Golden SAML).',
          "Set args: { idp_cert: '-----BEGIN CERTIFICATE-----…' } (preferred) or a SHA-256 idp_cert_fingerprint."),
    _rule('OGL-025', 'sso', 'high', 'SSO / IdP endpoint uses plain http://', 'CWE-319', 'T1557',
          'An OmniAuth provider (SAML SSO target, OIDC issuer / endpoints, CAS, OAuth site) is configured with an http:// '
          'URL; assertions or authorization codes can be intercepted.',
          'Use https:// endpoints for every identity provider.'),
    _rule('OGL-026', 'sso', 'medium', 'OmniAuth client secret stored inline', 'CWE-798', 'T1552.001',
          'An OmniAuth provider contains app_secret / client_secret / secret in clear text in gitlab.rb.',
          "Read it from the environment (ENV['OIDC_SECRET']) or an encrypted secret store; restrict gitlab.rb to 0600."),
    # ── LDAP ───────────────────────────────────────────────────
    _rule('OGL-027', 'ldap', 'high', 'LDAP certificate verification disabled', 'CWE-295', 'T1557',
          'verify_certificates: false lets anyone who can intercept traffic impersonate the directory and harvest every '
          'user password GitLab forwards during LDAP bind.',
          'verify_certificates: true and set tls_options: { ca_file: /etc/gitlab/trusted-certs/ldap-ca.pem }.'),
    _rule('OGL-028', 'ldap', 'high', 'LDAP connection is unencrypted (encryption: plain)', 'CWE-319', 'T1040',
          'User passwords submitted at the GitLab login page are relayed to the LDAP server in clear text.',
          "Use encryption: 'simple_tls' (LDAPS, 636) or 'start_tls' (389)."),
    _rule('OGL-029', 'ldap', 'medium', 'LDAP bind password in gitlab.rb', 'CWE-260', 'T1552.001',
          'The LDAP service-account password is stored in clear text inside gitlab.rb.',
          "Use password: ENV['LDAP_BIND_PW'] / gitlab-ctl set-secret (encrypted secrets), keep the account read-only."),
    # ── Secrets ────────────────────────────────────────────────
    _rule('OGL-030', 'secrets', 'high', 'SMTP password in clear text', 'CWE-260', 'T1552.001',
          "gitlab_rails['smtp_password'] is a literal value. Mail credentials allow phishing from the corporate relay; "
          'critical when gitlab.rb is world-readable.',
          "Use gitlab_rails['smtp_password'] via encrypted SMTP credentials (gitlab-rake gitlab:smtp:secret:edit) or an "
          'environment variable and chmod 0600 /etc/gitlab/gitlab.rb.'),
    _rule('OGL-031', 'secrets', 'medium', 'Database password in gitlab.rb', 'CWE-260', 'T1552.001',
          "gitlab_rails['db_password'] (or postgresql sql password) is stored in clear text; it unlocks every repository "
          'permission, CI variable and token hash in the database.',
          'Use Omnibus-managed peer authentication for a local database, or an env variable / vault-injected value.'),
    _rule('OGL-032', 'secrets', 'medium', 'Redis password in gitlab.rb', 'CWE-260', 'T1552.001',
          'redis password / gitlab_rails redis_password is stored in clear text.',
          'Inject via environment or a secrets manager and restrict gitlab.rb to 0600 root:root.'),
    _rule('OGL-033', 'secrets', 'high', 'Backup upload cloud credentials in gitlab.rb', 'CWE-798', 'T1552.001',
          "gitlab_rails['backup_upload_connection'] holds aws_secret_access_key / google_json_key_string / "
          'azure_storage_access_key. Anyone reading gitlab.rb can download every backup (all repositories and the secrets '
          'file).',
          'Use use_iam_profile => true / Workload Identity / managed identity instead of static keys.'),
    _rule('OGL-034', 'secrets', 'medium', 'Shared secret / token inline in gitlab.rb', 'CWE-798', 'T1552.001',
          'A service shared secret (gitlab_shell secret_token, gitaly / praefect auth_token, registry http_secret, '
          'workhorse secret, pages api_secret_key, kas api_secret …) is pinned in gitlab.rb.',
          'Let Omnibus generate and store it in gitlab-secrets.json (0600) unless multi-node; then distribute via '
          'configuration management secrets.'),
    _rule('OGL-035', 'secrets', 'medium', 'SMTP without TLS or with verification disabled', 'CWE-319', 'T1040',
          "SMTP delivery uses smtp_openssl_verify_mode 'none' or neither smtp_tls nor STARTTLS; credentials and "
          'password-reset links travel in clear text.',
          "gitlab_rails['smtp_enable_starttls_auto'] = true (or smtp_tls for 465) and smtp_openssl_verify_mode = 'peer'."),
    # ── Permissions ────────────────────────────────────────────
    _rule('OGL-036', 'perms', 'critical', 'gitlab-secrets.json is world-readable', 'CWE-732', 'T1552.001',
          'gitlab-secrets.json holds db_key_base, otp_key_base, secret_key_base and OIDC signing keys. With those any '
          'local user can decrypt CI variables, 2FA seeds and forge sessions.',
          'chown root:root /etc/gitlab/gitlab-secrets.json && chmod 0600 /etc/gitlab/gitlab-secrets.json'),
    _rule('OGL-037', 'perms', 'medium', 'gitlab-secrets.json permissions broader than 0600', 'CWE-732', 'T1552.001',
          'The secrets file is group-readable or writable.',
          'chmod 0600 /etc/gitlab/gitlab-secrets.json'),
    _rule('OGL-038', 'perms', 'medium', 'gitlab.rb readable by other users', 'CWE-732', 'T1552.001',
          'gitlab.rb is world-readable; escalated when it contains literal secrets.',
          'chmod 0600 /etc/gitlab/gitlab.rb (Omnibus default).'),
    _rule('OGL-039', 'perms', 'critical', 'gitlab.rb writable by non-root users', 'CWE-732', 'T1574',
          'gitlab.rb is Ruby evaluated as root by gitlab-ctl reconfigure; write access equals root code execution.',
          'chown root:root /etc/gitlab/gitlab.rb && chmod 0600 /etc/gitlab/gitlab.rb'),
    _rule('OGL-040', 'perms', 'high', 'Runner config.toml readable by other users', 'CWE-732', 'T1552.001',
          'config.toml contains runner authentication tokens and often cloud cache keys.',
          'chmod 0600 /etc/gitlab-runner/config.toml'),
    # ── Registry ───────────────────────────────────────────────
    _rule('OGL-041', 'registry', 'medium', 'Registry allows anonymous pull', 'CWE-306', 'T1530',
          'The registry is configured to accept anonymous / unauthenticated pulls; images of private projects (often with '
          'baked-in secrets) can be downloaded without a token.',
          'Remove anonymous access settings and keep GitLab JWT token auth (registry auth realm) for all pulls.'),
    # ── Services ───────────────────────────────────────────────
    _rule('OGL-042', 'services', 'high', 'Puma exposed directly without NGINX', 'CWE-668', 'T1190',
          "The bundled NGINX is disabled and puma['listen'] / puma['port'] is reachable on a network interface. Rails is "
          'served without TLS, request buffering or Workhorse (large uploads, Git HTTP bypass).',
          "Keep nginx['enable'] = true, or front Workhorse with your own TLS proxy and bind puma['listen'] = '127.0.0.1'."),
    _rule('OGL-043', 'services', 'high', 'Gitaly listens on TCP without TLS', 'CWE-319', 'T1040',
          'Gitaly serves repository RPCs over plain TCP on a network interface; repository data and the auth token can be '
          'sniffed.',
          "Use gitaly['configuration'] tls_listen_addr with a certificate and tls:// storage URLs."),
    _rule('OGL-044', 'services', 'medium', 'Embedded Mattermost enabled with permissive defaults', 'CWE-1188', 'T1136',
          'The bundled Mattermost (deprecated in Omnibus) is enabled with open server / e-mail sign-up or default '
          'settings, creating a second, weakly governed user base.',
          "Disable mattermost['enable'] or set team_enable_open_server = false and email sign-up off; migrate to a "
          'standalone Mattermost.'),
    _rule('OGL-045', 'services', 'info', 'SSH password authentication on GitLab host', 'CWE-308', 'T1110',
          'The host sshd allows PasswordAuthentication while GitLab Shell serves Git over the same daemon; brute-force '
          'against system accounts is possible.',
          'PasswordAuthentication no in /etc/ssh/sshd_config (git user uses keys only).'),
    # ── Monitoring ─────────────────────────────────────────────
    _rule('OGL-046', 'monitor', 'info', 'Bundled Grafana enabled (legacy)', 'CWE-1104', 'T1190',
          "grafana['enable'] is true. The bundled Grafana was deprecated and removed from Omnibus in 16.3; it no longer "
          'receives security updates.',
          'Remove the setting and use an external, maintained Grafana.'),
    _rule('OGL-047', 'monitor', 'medium', 'Prometheus listens on all interfaces', 'CWE-200', 'T1592',
          "prometheus['listen_address'] is 0.0.0.0 / ':9090'; unauthenticated metrics reveal internals and the admin API "
          'can delete series.',
          "prometheus['listen_address'] = 'localhost:9090'"),
    _rule('OGL-048', 'monitor', 'high', 'Monitoring allow-list open to the world', 'CWE-284', 'T1592',
          "gitlab_rails['monitoring_whitelist'] contains 0.0.0.0/0 / ::/0: /-/metrics, /-/readiness and /-/liveness (with "
          'detailed checks) are public.',
          "gitlab_rails['monitoring_whitelist'] = ['127.0.0.0/8', '<prometheus-host>/32']"),
    _rule('OGL-049', 'monitor', 'info', 'Service Ping / usage data enabled', 'CWE-359', 'T1020',
          "gitlab_rails['usage_ping_enabled'] is true; aggregated instance usage is sent to GitLab Inc.",
          "gitlab_rails['usage_ping_enabled'] = false if your privacy policy requires it."),
    _rule('OGL-050', 'monitor', 'medium', 'Prometheus monitoring enabled with public scrape targets', 'CWE-200', 'T1592',
          "prometheus_monitoring['enable'] is on and at least one scrape endpoint is bound publicly.",
          'Keep the monitoring stack bound to loopback or put it behind a firewall.'),
    # ── Database / Redis ───────────────────────────────────────
    _rule('OGL-051', 'database', 'high', 'Bundled PostgreSQL listens on all interfaces', 'CWE-668', 'T1190',
          "postgresql['listen_address'] is '*' or 0.0.0.0.",
          'Keep the unix socket default or bind to the private replication address only.'),
    _rule('OGL-052', 'database', 'critical', 'PostgreSQL trust authentication for network ranges', 'CWE-287', 'T1078',
          "postgresql['trust_auth_cidr_addresses'] includes non-loopback ranges; hosts in it log in as any role without a "
          'password.',
          'Limit trust to 127.0.0.1/32 and use md5/scram for others.'),
    _rule('OGL-053', 'database', 'medium', 'PostgreSQL SSL disabled on network listener', 'CWE-319', 'T1040',
          "postgresql['ssl'] is off while PostgreSQL listens on the network.",
          "postgresql['ssl'] = 'on'"),
    _rule('OGL-054', 'database', 'medium', 'Rails connects to remote DB without TLS', 'CWE-319', 'T1040',
          "gitlab_rails['db_host'] is remote and db_sslmode is disable / allow / prefer (or unset).",
          "gitlab_rails['db_sslmode'] = 'verify-full'; gitlab_rails['db_sslrootcert'] = '<ca.pem>'"),
    _rule('OGL-055', 'database', 'critical', 'Redis bound to network without password', 'CWE-306', 'T1190',
          "redis['bind'] is a network address and no redis['password'] is set; anyone reachable can read sessions, "
          'Sidekiq jobs and achieve RCE via job injection.',
          "redis['bind'] = '127.0.0.1' or set a strong password and TLS."),
    # ── Geo ────────────────────────────────────────────────────
    _rule('OGL-056', 'geo', 'high', 'Geo secondary communicates without TLS', 'CWE-319', 'T1557',
          'A Geo secondary role is configured and the site / primary URL is http://; JWT-authenticated replication of '
          'repositories and uploads is unencrypted.',
          'Use https:// external_url on all Geo sites.'),
    _rule('OGL-057', 'geo', 'high', 'Geo replication database without TLS', 'CWE-319', 'T1040',
          "Geo secondary / tracking database uses sslmode disable or postgresql['sslmode'] is off for replication.",
          "Set gitlab_rails['db_sslmode'] / geo_secondary['db_sslmode'] = 'verify-full' and postgresql['ssl'] = 'on'."),
    # ── Runner ─────────────────────────────────────────────────
    _rule('OGL-058', 'runner', 'critical', 'Runner executes jobs in privileged containers', 'CWE-250', 'T1611',
          'privileged = true lets any CI job (any developer, any MR from a fork on shared runners) escape to the runner '
          'host as root.',
          'privileged = false; use rootless BuildKit / Kaniko for image builds.'),
    _rule('OGL-059', 'runner', 'critical', 'Docker socket mounted into CI jobs', 'CWE-250', 'T1611',
          '/var/run/docker.sock in volumes gives every job root on the runner host and access to other jobs.',
          'Remove the socket mount; use docker:dind with TLS on a dedicated runner or Kaniko.'),
    _rule('OGL-060', 'runner', 'medium', 'Runner uses the shell executor', 'CWE-653', 'T1059',
          'executor = "shell" runs jobs directly as gitlab-runner on the host without isolation; jobs can read other '
          'jobs’ builds and caches.',
          'Use docker / kubernetes executors with ephemeral environments.'),
    _rule('OGL-061', 'runner', 'high', 'Runner coordinator URL uses http://', 'CWE-319', 'T1557',
          'The runner fetches jobs (scripts, CI variables, tokens) over plain HTTP.',
          'url = "https://gitlab.example.com/"'),
    _rule('OGL-062', 'runner', 'medium', 'Runner Docker daemon over TCP without TLS', 'CWE-319', 'T1611',
          'host = "tcp://…" with tls_verify = false; the Docker API is unauthenticated on the network.',
          'Use tcp with tls_verify = true and client certificates, or the local socket.'),
    _rule('OGL-063', 'runner', 'high', 'Dangerous Linux capabilities added to jobs', 'CWE-250', 'T1611',
          'cap_add includes ALL / SYS_ADMIN / SYS_PTRACE / NET_ADMIN / SYS_MODULE.',
          'Remove cap_add or add only the minimum.'),
    _rule('OGL-064', 'runner', 'high', 'seccomp / AppArmor disabled for jobs', 'CWE-693', 'T1611',
          'security_opt contains seccomp:unconfined or apparmor:unconfined.',
          'Remove the unconfined profiles.'),
    _rule('OGL-065', 'runner', 'medium', 'Sensitive host paths mounted into jobs', 'CWE-668', 'T1611',
          'volumes mount /, /etc, /root, /var/lib/docker or similar host paths into job containers.',
          'Mount only dedicated cache directories, read-only where possible.'),
    # ── Backups ────────────────────────────────────────────────
    _rule('OGL-066', 'backup', 'info', 'Backups kept forever (backup_keep_time 0)', 'CWE-404', 'T1005',
          "gitlab_rails['backup_keep_time'] is 0 or unset: old archives (with historical secrets) accumulate.",
          "gitlab_rails['backup_keep_time'] = 604800 (7 days) and lifecycle rules on remote storage."),
    _rule('OGL-067', 'backup', 'medium', 'Backup archives world-readable', 'CWE-732', 'T1005',
          "gitlab_rails['backup_archive_permissions'] grants read access to group/others.",
          "gitlab_rails['backup_archive_permissions'] = 0600"),
    # ── Lifecycle ──────────────────────────────────────────────
    _rule('OGL-068', 'lifecycle', 'info', 'GitLab version outside security maintenance', 'CWE-1104', 'T1190',
          'The installed GitLab version is older than the three most recent minor releases that receive security fixes '
          '(heuristic, see --explain).',
          'Upgrade along the official upgrade path.'),
    # ── Hygiene ────────────────────────────────────────────────
    _rule('OGL-069', 'parser', 'low', 'Unknown top-level gitlab.rb key (possible typo)', 'CWE-1188', 'T1562',
          'The key is not a known Omnibus attribute but closely resembles one; reconfigure may fail or the setting is '
          'silently ignored.',
          'Fix the spelling.'),
    _rule('OGL-070', 'parser', 'low', 'Setting assigned more than once', 'CWE-1188', 'T1562',
          'The same key is assigned several times; only the last assignment wins, earlier hardening is lost.',
          'Keep a single assignment per key.'),
    _rule('OGL-071', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.',
          '—'),
    _rule('OGL-072', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.',
          'Report this to owlsec.org.'),
    _rule('OGL-073', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a file.',
          'Check path and permissions.'),
    _rule('OGL-074', 'parser', 'info', 'Statement could not be parsed', '', '',
          'A gitlab.rb / config.toml statement is not a recognised literal; it was ignored.',
          'Review the statement.'),
    # ── Positive controls ──────────────────────────────────────
    _rule('OGL-075', 'url', 'pass', 'HTTPS enforced on external_url', 'CWE-319', 'T1557',
          'external_url is https://.',
          'Keep external_url on https:// with a valid certificate.'),
    _rule('OGL-076', 'auth', 'pass', 'Two-factor authentication enforced', 'CWE-308', 'T1110',
          '2FA is required instance-wide.',
          'Keep 2FA enforcement on; review the grace period.'),
    _rule('OGL-077', 'auth', 'pass', 'Public sign-up disabled', 'CWE-284', 'T1136',
          'gitlab_signup_enabled is false.',
          'Keep sign-up disabled; provision users via SSO/LDAP.'),
    _rule('OGL-078', 'perms', 'pass', 'gitlab-secrets.json is 0600', 'CWE-732', 'T1552.001',
          'Secrets file permissions are strict.',
          'Keep root:root 0600 and exclude the file from shared backups.'),
])
