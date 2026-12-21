# OSbom — Software Bill of Materials & Advisories
# Generates an SBOM from lockfiles (requirements/Pipfile/poetry, package-lock/
# npm-shrinkwrap/yarn/pnpm, go.mod/go.sum, Cargo.lock, Gemfile.lock,
# composer.lock) with recursive project discovery and purl generation; exports
# CycloneDX 1.5, SPDX 2.3, CSV, Markdown and native JSON; classifies licenses;
# and matches dependencies against an offline advisory DB (built-in + external
# JSON / OSV-lite) with a version-range matcher, SBOM diff, hash inventory and a
# CI policy gate. Offline by default.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
