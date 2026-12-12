from __future__ import annotations

import re
from typing import Set, Tuple

OMNIBUS_KEYS: Set[str] = set("""
external_url registry_external_url pages_external_url mattermost_external_url gitlab_kas_external_url
roles gitlab_rails nginx registry registry_nginx pages_nginx mattermost_nginx gitlab_kas_nginx gitlab_pages
mattermost puma sidekiq gitlab_workhorse gitaly praefect gitlab_shell gitlab_sshd postgresql redis
redis_exporter postgres_exporter node_exporter gitlab_exporter prometheus prometheus_monitoring alertmanager
grafana pgbouncer pgbouncer_exporter patroni consul letsencrypt logrotate logging user web_server
high_availability geo_secondary geo_primary_role geo_secondary_role geo_logcursor geo_postgresql gitlab_kas
sentinel redis_sentinel_role redis_master_role redis_replica_role monitoring_role postgres_role
application_role sidekiq_role consul_role pgbouncer_role patroni_role praefect_role gitaly_role
spamcheck package manage_accounts manage_storage_directories git_data_dirs storage_check crond mailroom
gitlab_ci unicorn gitlab_backup_cli openbao gitlab_workhorse_env pg_upgrade_tool_version
""".split())


_PUBLIC_OAUTH = {"github", "google_oauth2", "gitlab", "bitbucket", "twitter", "facebook", "auth0",
                 "salesforce", "alicloud", "atlassian_oauth2", "jwt"}


_WEAK_CIPHER_RE = re.compile(r"(^|[:\s!+-])(NULL|EXPORT|EXP-|aNULL|eNULL|ADH|AECDH|RC4|DES-CBC|3DES|"
                             r"DES-CBC3|MD5|IDEA|SEED|PSK)", re.I)


_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?!\.[23])(\.[01])?)\b")


_SECRETISH_RE = re.compile(r"(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
                           r"credential|json_key|account[_-]?key|sas)", re.I)


_SENSITIVE_MOUNTS = ("/", "/etc", "/root", "/home", "/var/lib/docker", "/var/run", "/run", "/proc",
                     "/sys", "/dev", "/boot", "/var/opt/gitlab", "/etc/gitlab", "/var/lib/kubelet")


_DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH",
                   "SYS_RAWIO", "BPF", "SYS_BOOT"}


_GITLAB_LATEST: Tuple[int, int] = (19, 5)
