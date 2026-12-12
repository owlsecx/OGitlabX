<h1 align="center">🦉 OGitlabX</h1>

<p align="center"><b>Offline GitLab (Self-Managed / Omnibus) Config Auditor</b><br/>
gitlab.rb & friends — sign-up, 2FA, TLS, tokens, CI/runner, registry exposure</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.1-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGitlabX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OGitlabX parses GitLab configuration files offline and read-only; it never connects to a GitLab instance. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OGitlabX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OGitlabX audits a self-managed GitLab (Omnibus) node's configuration for the
mistakes that expose it: open public sign-up, 2FA not enforced, weak or missing
TLS, tokens/secrets left in config, and permissive CI/runner and container-
registry settings. It merges every relevant file into one view of the node,
grades the result and prints hardened settings.

---

## 💭 Why I built this

A self-managed GitLab holds an organisation's entire source tree and its CI
secrets, yet its security lives across `gitlab.rb`, secrets files and a dozen
toggles that default to "convenient." The dangerous ones — open sign-up, no 2FA,
runners that will run anything — are easy to miss in a 2000-line `gitlab.rb`. I
wanted an offline auditor that merges the config into one node view, checks the
same hardening questions, and hands me the fixed settings, without logging into
the instance. That is OGitlabX.

---

## ✨ Features

- Merged **install model** across every config file of a node
- Checks: public **sign-up**, **2FA** enforcement, **TLS**, exposed **tokens/secrets**
- **CI / runner** and **container-registry** exposure review; access controls
- YAML-lite / TOML-lite / JSON parsing of GitLab config dialects
- Positive controls (credit for things done right); CWE + MITRE ATT&CK mapping
- Weighted grade, hardened templates, `--demo` self-test, `--fail-on` CI gate
- Exports TXT / JSON / CSV / SARIF; interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OGitlabX` from the
[v1.0 release](https://github.com/owlsecx/OGitlabX/releases/tag/v1.0):

```bash
chmod +x OGitlabX
./OGitlabX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OGitlabX.git
cd OGitlabX
python3 -m ogitlabx --help        # run in place
pip install .                  # or install the `OGitlabX` command
```

---

## 🚀 Usage

```bash
OGitlabX                                  # interactive menu
OGitlabX --demo
OGitlabX /etc/gitlab/gitlab.rb
OGitlabX --root /mnt/image --scan --format sarif -o gitlab.sarif --fail-on high
OGitlabX --list-rules
OGitlabX --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ogitlabx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OGitlabX.desktop
ogitlabx/
ogitlabx/__init__.py
ogitlabx/__main__.py
ogitlabx/access.py
ogitlabx/ansi_colour_system.py
ogitlabx/cli_mode.py
ogitlabx/configuration.py
ogitlabx/demo_self_test.py
ogitlabx/discovery.py
ogitlabx/entry_point.py
ogitlabx/finding_model.py
ogitlabx/hardened_templates.py
ogitlabx/install_model_merged_view_of_every_file_of_one_gitlab_node.py
ogitlabx/interactive_modules.py
ogitlabx/knowledge_base.py
ogitlabx/menu.py
ogitlabx/path_helpers_root_aware.py
ogitlabx/positive_controls.py
ogitlabx/rendering.py
ogitlabx/rule_catalogue_id_metadata_cwe_mitre_att_ck_mapping.py
ogitlabx/save.py
ogitlabx/ui_primitives.py
ogitlabx/value_helpers.py
ogitlabx/yaml_lite_toml_lite_json.py
```

---

## 🔍 Transparency

OGitlabX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OGitlabX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OGitlabX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
