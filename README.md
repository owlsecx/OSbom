<h1 align="center">🦉 OSbom</h1>

<p align="center"><b>Software Bill of Materials & Advisories</b><br/>
lockfiles · SBOM · CycloneDX · SPDX · licenses · CVE · hashes · diff · policy · offline matching</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **OFFLINE BY DEFAULT.** OSbom reads lockfiles and matches them against a
> local advisory database — it makes **no network calls** unless you explicitly
> pass `--fetch-advisories`. Scan only projects you are authorised to assess.

## 📌 Overview

OSbom builds a **Software Bill of Materials** from a project's lockfiles and
matches it against an **offline advisory database**. It parses
`requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `package-lock.json` /
`npm-shrinkwrap`, `yarn.lock` (v1 + berry), `pnpm-lock.yaml`, `go.mod` /
`go.sum`, `Cargo.lock`, `Gemfile.lock` and `composer.lock` — extracting name,
version, scope and ecosystem, generating a **package URL (purl)** for each, and
discovering projects recursively with an exclude list and depth limit.

It exports the inventory as **CycloneDX 1.5**, **SPDX 2.3**, CSV, Markdown and
native JSON; classifies **licenses** from `LICENSE`/`COPYING` and lockfile
metadata; and flags known-vulnerable packages via a **version-range matcher**
(`=`, `==`, `<`, `<=`, `>`, `>=`, `!=`, comma-AND, `||`-OR, `*` wildcard) against
a built-in demo DB plus external JSON / OSV-lite imports. Rounding it out:
a **SHA-256 hash inventory**, an **SBOM diff** (added / removed / updated), and a
**policy gate** (`--fail-on`, allowlist, ignored ids, CI exit codes).

## 💭 Why I built this

Supply-chain risk lives in lockfiles, but most SBOM tooling wants to phone home
to a service or pull a huge vulnerability feed before it will tell you anything.
I wanted one tool that reads the lockfiles I already have, produces a standard
SBOM I can hand to anyone (CycloneDX / SPDX), and matches against an advisory DB
that ships with it — so it works on an air-gapped box, in CI, or on a laptop on
a plane, and only touches the network if I explicitly ask it to.

## ✨ Features

- **Parsers** — pip / Pipenv / poetry, npm / yarn / pnpm, Go, Cargo, Bundler, Composer
- **Discovery** — recursive, exclude list, depth limit, per-file error isolation
- **purl** — Package URL generation per ecosystem
- **SBOM export** — CycloneDX 1.5 JSON, SPDX 2.3 JSON, CSV, Markdown, native JSON
- **Licenses** — SPDX-id classifier for `LICENSE`/`COPYING` + lockfile metadata
- **Advisories** — offline DB (built-in + external JSON / OSV-lite), optional explicit `--fetch-advisories`
- **Matching** — cross-ecosystem version-range matcher
- **Integrity** — SHA-256 hash inventory of lockfiles and artifacts
- **Diff** — added / removed / updated packages between two SBOMs
- **Policy** — `--fail-on`, allowlist, ignored advisory ids, CI exit codes
- Interactive menu and full CLI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSbom.git
cd OSbom
pip install .           # installs the `OSbom` command
# or: python3 -m osbom
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OSbom                                    # interactive menu
OSbom --scan ./myproject                  # discover lockfiles & build SBOM
OSbom --scan . --format cyclonedx -o sbom.json
OSbom --scan . --format spdx -o sbom.spdx.json
OSbom --scan . --advisories advisories.json --fail-on high
OSbom --diff old-sbom.json new-sbom.json  # SBOM diff
OSbom --version
```

## 🗂️ Project layout

A Python package (`osbom/`): `identity`, `colours`, `ui`, `config`,
`severity`, `pkgmodel`, `version_match`, `lockfiles`, `discovery`, `licenses`,
`hashes`, `advisories`, `matching`, `scan`, `exporters`, `sbom_diff`, `render`,
`save`, `modules`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSbom/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
