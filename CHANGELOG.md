# Changelog

All notable changes to this container image are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Maintained by **Daniel G. Cosenza from FNX Labs**.

<!-- changelog:auto -->

## [6.06.7] — 2027-01-01

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - **Rust builder:** `rust:1.100.1-slim-trixie` pinned at `sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (88 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:49dbb13e21d6c3f17881f59313c5458d2a71c977ba7bb99bfbfdb65c197a62ef` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.7] — 2026-12-31

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - **Rust builder:** `rust:1.100.1-slim-trixie` pinned at `sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (88 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:e56d50dd06349264ab64cbb85c156ce796801d2bc2f2b3fea7b646312653bf5a` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.7] — 2026-12-30

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - **Rust builder:** `rust:1.100.1-slim-trixie` pinned at `sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (88 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:9c5f95aa05796ba7600a554c8bc79092b05e02b95ea8b95eeec98277a7c01283` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.7] — 2026-12-29

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - **Rust builder:** `rust:1.100.1-slim-trixie` pinned at `sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (87 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:f5ebffa0246032fc6d4a4537b7226713575658883a7466b21d12ce9dc743d204` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.6] — 2026-12-28

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - **Rust builder:** `rust:1.100.1-slim-trixie` pinned at `sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (86 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:c213e77eee855aa39d2c800868510813cba3cccf6b976f8832dfd46422a33859` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-27

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (86 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:d197b6471a6ab759a734ad35245ec67cc0f0e45217edc5b1a37892973b7dcbdb` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-26

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-130505`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:2e97b1130bc385d7195a8d81770ce022deb87956421c3d8c71a21b3dba7783e2` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-25

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (87 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:6f6367a2170308f70f4a0e7f1906674d42dba4a3a90d9a786e6b8136b4b70461` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-24

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.3 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (86 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:7d0479a8e5e21919297574528500faf4959fd41284e94f5be6d8ebf556c845ef` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-23

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.2 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (86 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:f2751d0d1e17f611e6c13d1053a3073c562b842245e622ee0284ecbc2998ff0f` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-22

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-135109`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:8dde25ffc92c8b5a3405ff173169528f617eb76eac77cf2a0183ed7a3fa94ada` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-12-21

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (77 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:46402a4bb92d0a5e432c9c8eddb7c4b3d6b32f29023bb446d3634a47bc7d58b9` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-12-20

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (77 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:14a78dd7f2b1c0a037361aba38bb43a22d912441a54ea97ed49e7d5df9188b0f` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-19

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747` (refreshed)
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:7431b4b97b9492df0caa432bb1ea7f2c82c7018d2f7a19ae682695d521b74ac2`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:94a54516416eeca39245e802376f6656a155690645bf88eb0addaceeb7bffa45` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-18

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-125628`, `CVE-2026-18204`, `CVE-2026-18410`, `CVE-2026-18609`, `CVE-2026-66899`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:7bf94c4d27b13d15a6145fad7e37dc47e6f00ea2941651a5b4bc0358e3261c0d` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-17

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-16271`, `CVE-2026-17588`, `CVE-2026-66900`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:726dd40b92d401c42903269cc88328e68f4c38e600a0a191b14c08fbf7a430e1` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-16

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.6.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (77 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:cd71709b6f36785f8d224467e0d63e513a2409e29df09948adb832de6e645ee9` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-12-14

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (78 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:6498783bf1e30d09e2b17634a106178b4bcc2e79943fba718bcfcc2fc25cc590` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-13

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-125712`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:1d943f24455057adf8d11067220ab4ae1d89a513c136ff255cd055eb4bee9740` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-12-12

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.2-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-115791`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:576f0b7eb8f3f127cc8dde0a1352d4ece44a413dd4ee731b654f6eb2445fec1d` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-11

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (79 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:f834bc2fde5048d8b901297c53440ae93a4deddb9e0d9a9d8f92e71341fc5c20` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-10

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.1 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.5-trixie` pinned at `sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-101291`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:37e4ecf97882e436340ee3e76d237d9f6526f5d5680c5a0be071ddff9a467548` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-08

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (79 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:6af3a3b96ca5123d5e5e61e4e9a93fc3d0fb8136c3f096dc0372577a07169dee` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-07

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (79 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:592dd6caad8add31e36fa72a80540edf2b13df0bec99d88e15fae1c4e7c2f46e` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-06

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (79 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:79ccc3ea38f5051e2b9c002be941182e7f145e67edccd37ed860ce7dada72dbd` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-05

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.6.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-107494`, `CVE-2026-124709`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:3b3979a688a0dbff47a0e711629b657a5aba98aee1fef591065fcf5befbc6ee6` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-04

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (78 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:d24df0a5060bd226ec71b660d51a27f661bca947134823ecdf7f7db45f2a8178` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-12-03

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (78 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:70c85eff7f07cd7d928fca51cfd6a487449175bf813ee25e3a6364339c09a0ba` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-12-01

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (75 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/fnxvm@sha256:be4a02a11caf63efcb5ad2bbb6dbe181430deb3b5047057f2cc56cfcaed194b7` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [6.06.5] — 2026-11-30

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- CVEs resolved since previous scan: `CVE-2026-86139`.
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/fnxvm@sha256:745b83ed281d62eb87c13bea2f5aa04dc3c9aae07268f015728048a4bf84c71f` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-11-29

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/fnxvm@sha256:8f231310f2303982cf817bb27cf6fa2aeae013554f6e4239fb8484b33dc0dda1` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-11-28

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/fnxvm@sha256:87fee553e2106f5e5c23d773e56c126cf737961abff99abf3a3837c0152a0ac2` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [6.06.5] — 2026-11-27

### Fixed
- **Debian multi-connection `"Too many redirects"` mirror resilience (`src/common/download.sh`, `src/fnxvm-resolve`, `src/generic/install.sh`):**
  - **Root cause:** `cdimage.debian.org` (backed by the ACC Umeå redirector cluster) returns HTTP `302` redirects to backend mirror nodes that can cross-redirect under parallel-connection load, while `aria2` never resets `Request::redirectCount_` on HTTP `200`/`206` responses and aborts fatally with `errorCode=23 Too many redirects: count=20`.
  - Pre-resolve HTTP redirect chains once up front (`resolveDownloadUrl` via `curl` `HEAD`, falling back to `Range: bytes=0-0` with `--max-filesize` guard) before invoking `aria2c` so all parallel connections download directly from the resolved mirror with 0 redirect hops; add `--min-split-size=20M` and automatic single-connection downgrade when a mirror advertises `Accept-Ranges: none`.
  - Fail fast (`rc=23`) on hard redirect loops instead of repeating the broken URL, and wire automatic official mirror fallback in `src/generic/install.sh` (`FNXVM_MIRROR_URLS` populated from `fnxvm-resolve` for `debian` and `haiku`). Checksum manifests (`SHA256SUMS` + `SHA256SUMS.sign`) are still always fetched from canonical `cdimage.debian.org` and verified fail-closed with `gpgv` + SHA-256.
- **Standalone `init.sh` default (`src/common/init.sh`):** Default `SUPPORT` inside `init.sh` so sourcing it outside `entry.sh` cannot trigger `SUPPORT: unbound variable`.

### Added
- **Automated redirect & mirror fallback tests (`tests/test_download_redirects.py`, invoked by `tests/smoke.sh` on both `amd64` and `arm64`):** Exercises 302 pre-resolution (asserting exactly 1 redirector hit under `CONNECTIONS=4`), looping 302 fail-fast (`rc=23`) with automatic mirror fallback recovery, `Accept-Ranges: none` single-connection downgrade, Debian resolver fallback mirrors, and `init.sh` `SUPPORT` default.

---

## [6.06.4] — 2026-11-27

### Fixed
- **Debian CD GPG keyring (`keys/debian-cd.asc` -> `/etc/fnxvm/keys/debian-cd.gpg`):** Replaced the previously UID-less key export (which caused `gpgv` to fail with `No public key` and prevented `OS=debian` from booting) with all three complete official Debian CD signing keys from `hkps://keyring.debian.org` matching [debian.org/CD/verify](https://www.debian.org/CD/verify) (`10460DAD76165AD81FBC0CE9988021A964E6EA7D`, `DF9B9C49EAA9298432589D76DA87E80D6294BE9B`, `F41D30342F3546695F65C66942468F4009EA8AC3`, with full user IDs, self-signatures, and subkeys).
- **Ubuntu CD GPG keyring (`keys/ubuntu-cd.asc`):** Refreshed cleanly (`--export-options export-clean`) from `hkps://keyserver.ubuntu.com` (`843938DF228D22F7B3742BC0D94AA3F0EFE21092`, shrinking from 65 KB of third-party keyserver noise to 1.7 KB) and verified against official Ubuntu docs; confirmed `keys/omarchy.asc` (`40DFB630FF42BCFFB047046CF0134EE680CAC571`) matches `keys.openpgp.org` and `omacom/omarchy` verbatim.
- **Fail-closed cleanup & diagnostics (`src/generic/install.sh`):** Log `gpgv` stderr on signature verification failure and delete the unverified downloaded ISO on every failure path in `verifyFnxvmDownload`.

### Added
- **Build-time keyring validation (`Dockerfile`):** After dearmoring `keys/*.asc`, `asset-builder` imports each `.gpg` keyring with `gpg --batch --import` and asserts `pub:`, `uid:`, and `fpr:` packets exist, making UID-less keyrings impossible to build.
- **Automated live keyring, signature, and checksum verification (`tests/test_verify_keyrings.py`, invoked by `tests/smoke.sh` on both `amd64` and `arm64`):**
  - Verifies every bundled `/etc/fnxvm/keys/*.gpg` keyring contains pinned fingerprints, User IDs, and UID self-signatures (cross-checked with host `gpg --import`).
  - Downloads live Debian `SHA256SUMS` + `SHA256SUMS.sign` (`amd64` live GNOME/KDE and `arm64` DVD-1) and Ubuntu `SHA256SUMS` + `SHA256SUMS.gpg` (`amd64` and `arm64`) inside the built container and verifies them with `gpgv --keyring /etc/fnxvm/keys/...` plus negative tampered-file rejection tests.
  - Verifies Omarchy `.iso.sha256`, `.iso.sig` issuer fingerprint (`amd64` + `arm64`), and live `gpgv` verification against Omarchy's small official signed `omarchy-keyring` package (`pkgs.omarchy.org`), plus negative tampered-file rejection (full multi-GB ISO `.iso.sig` check runs at runtime).
  - Exercises live small checksum-file fetches and parsing for Daemonarchy (`amd64` + `arm64`), FreeBSD (`amd64` + `arm64`), and Haiku (`amd64`, including `.minisig`).
- Documented pinned vendor OpenPGP key fingerprints and official verification sources in `README.md` (`Security`) and `THIRD-PARTY-NOTICES.md`.

---

## [6.06.3] — 2026-11-27

### Added
- **Universal Web / noVNC bidirectional clipboard:**
  - Async Clipboard API integration (`navigator.clipboard.writeText` / `readText`) over HTTPS and `localhost` with graceful fallback to the Clipboard panel on plain HTTP, Safari, Firefox, and mobile/tablet browsers (iOS/Android).
  - Guest copies populate the Clipboard panel automatically and sync to the client system clipboard when permitted (highlighting the Clipboard icon with a one-tap **Copy from VM** button when the browser requires a user gesture).
  - Client-to-guest paste works via automatic focus/click sync (when `clipboard-read` is granted), `Ctrl+V` / `Ctrl+Shift+V` / macOS `Cmd+V` interception without clobbering in-VM copy/paste, native DOM `paste` events, **Paste from Device**, **Copy to VM**, and non-ASCII-safe **Type (ASCII)** keystroke fallback (skips non-ASCII characters cleanly with a status notice instead of throwing).
  - Live clipboard transport and sync status indicator plus `Auto-sync system clipboard` toggle in the noVNC Clipboard panel.
- **Optional built-in HTTPS/WSS (`WEB_TLS=Y`):** Enables TLS 1.2/1.3 directly on `WEB_PORT` (`8006`) using user-supplied PEM files (`WEB_TLS_CERT` / `WEB_TLS_KEY`) or an auto-generated persisted ECDSA P-256 self-signed certificate (`/storage/.fnxvm-tls.{crt,key}`, optional `WEB_TLS_SAN`) using the existing `openssl` binary (zero extra packages). `fnxvm-healthcheck` probes `https://127.0.0.1:${WEB_PORT}/` when `WEB_TLS` is enabled.
- **Linux/BSD RDP forwarding (`RDP=Y`):** Forwards `3389/tcp` and `3389/udp` alongside SSH (`22`) in user-mode networking (`NETWORK=user`/`passt`/`slirp`), matching Windows's built-in `3389` forwarding for `xrdp` / GNOME Remote Desktop guests.
- **Automatic Windows SPICE VDAgent staging (`WINDOWS_VDAGENT=Y`):** At runtime during Windows x64/x86 unattended setup, downloads `spice-vdagent-{x64,x86}-0.10.0.msi` from official `spice-space.org`, verifies SHA-256 against both the live `sha256sum` file and pinned digest (fail-closed on mismatch, never bundled in the image), and silently installs via `SetupComplete.cmd`.
- **Comprehensive Clipboard documentation:** Access method (`noVNC`, `VNC`, `RDP`) × guest OS × client platform (Windows, macOS, Linux, ChromeOS, Android, iOS) matrix, verified VNC client notes (including QEMU Extended Clipboard requirements and macOS Screen Sharing limits), one-line guest agent/RDP install commands, and TLS reverse-proxy + `WEB_TLS=Y` examples.
- **Automated protocol and headless browser tests (CI on `amd64` + `arm64`):**
  - `tests/test_rfb_clipboard.py`: Pure-Python authenticated RFB 3.8 client verifying VNC Auth rejection/acceptance, Extended Clipboard (`0xC0A1E5CE`) capability negotiation, bidirectional multi-byte UTF-8 round-trip, and legacy `ClientCutText` delivery through live QEMU.
  - `tests/test_novnc_playwright.py`: Headless Chromium (Playwright) test verifying HTTP Basic Auth login, VNC auth, zero JS console/page errors, live bidirectional UTF-8 clipboard round-trip between browser and QEMU/RFB peer, **Paste from Device**, `Ctrl+V` interception, non-ASCII **Type** fallback, and `WEB_TLS=Y` HTTPS/WSS secure context.

### Fixed
- Fixed upstream noVNC `RFB.messages.extendedClipboardCaps` bitmask encoding and switched Extended Clipboard UTF-8 encode/decode to `TextEncoder` / `TextDecoder` (with fallback) for reliable multi-byte Unicode handling.

---

## [6.06.2] — 2026-11-27

### Added
- New guest OS **`OS=daemonarchy`** ([jordanhubbard/daemonarchy](https://github.com/jordanhubbard/daemonarchy), Omarchy Hyprland desktop on FreeBSD 16.0-CURRENT, not affiliated with Omarchy) with dynamic GitHub Releases resolution matching `^daemonarchy-[0-9]+\.[0-9]+\.[0-9]+$` (skipping package/checkout/extension feeds, drafts, and prereleases), graceful unauthenticated runtime fallback, fail-closed SHA-256 verification of the compressed `.iso.xz` prior to `xz -dc` decompression, and full `amd64` + `arm64` (UEFI-only community-validation) support.
- Host <-> guest clipboard sharing (`CLIPBOARD=Y|N`, default `Y`): attaches `virtio-serial-pci` + `com.redhat.spice.0` with QEMU 10's `-chardev qemu-vdagent,id=vdagent,name=vdagent,clipboard=on` for VNC/noVNC (and `spicevmc` when optional `SPICE=Y` is active); restores native `RFB.clipboardPasteFrom()` in the noVNC Clipboard panel alongside a **Type** keystroke fallback for guests without `spice-vdagent`.
- Configurable video acceleration via **`GPU=auto|virtio|virgl|qxl|std`** (default `auto`): installs official Debian 13 `qemu-system-modules-opengl`, `qemu-system-modules-spice`, and `libegl-mesa0`; selects safe software display devices when `/dev/dri` is absent; preserves Windows upstream defaults and Haiku VESA compatibility; gracefully falls back with a warning instead of crashing when `GPU=virgl` is requested without `/dev/dri`.
- Authenticated-by-default console access:
  - Web UI (`8006`, including `/websockify`, `/status`, and `/audio`) protected by nginx HTTP Basic Authentication with **bcrypt** hashes (`apache2-utils` `htpasswd -niB`), configured via `WEB_USER` (default `fnxvm`), `WEB_PASSWORD`, and `WEB_PASSWORD_FILE` (separate from Windows `USERNAME`/`PASSWORD`). Auto-generates a 24-character random password on first start, prints it once, and persists only its bcrypt hash in `/storage/.fnxvm-web.htpasswd`. Includes an explicit `WEB_AUTH=N` escape hatch with a loud startup warning.
  - VNC (`5900`) protected by QEMU `-vnc ...,password=on` configured over a private QMP Unix socket (`set_password`) via `VNC_PASSWORD` / `VNC_PASSWORD_FILE` (when unset, an independent random 8-character secret is generated, printed once, and persisted mode `0600` in `/storage/.fnxvm-vnc.secret`; it is never derived from the Web UI password and never exposed in `/proc/<pid>/cmdline`).
  - Container-internal Unix-socket nginx health endpoint (`/run/shm/nginx-health.sock`) for `fnxvm-healthcheck` so no unauthenticated TCP routes exist on port `8006`.
- Date-stamped tags (`<version>-<YYYYMMDD>`) are now immutable: a second same-day build publishes `<version>-<YYYYMMDD>.N` instead of re-pointing an already released tag.
- Expanded `tests/smoke.sh` to verify HTTP Basic Auth (`401`/`401`/`200`) on `8006`, WebSocket auth (`401`/`401`/`101`) on `/websockify`, RFB VNC Authentication (security type `2`, never `None`) on `5900`, first-start hash persistence across restarts, `WEB_PASSWORD_FILE`/`VNC_PASSWORD_FILE` secrets, `qemu-vdagent` + `virtio-serial` in QEMU args and live QMP `query-chardev`, `GPU=auto`/`virtio`/`virgl` fallback, `CLIPBOARD=N`, `WEB_AUTH=N`, and all 7 OS resolvers.

---

## [6.06.5] — 2026-11-27

### Automated Daily Build
- Verified components: dockur/windows `6.06`, qemus/qemu `7.50`, Base OS `Debian 13.8 (13.8-slim)`.
- Verified guest OS resolvers (HTTP 200): windows `Windows 11 (win11x64, build 26100.4349)`, haiku `R1/beta6 (amd64)`, freebsd `15.1-RELEASE`, daemonarchy `1.5.1 (FreeBSD 16.0-CURRENT, no LTS)`, debian `13.8.0 (GNOME / KDE)`, ubuntu `26.04.1 LTS`, omarchy `4.5.0 (rolling, no LTS)`.
- Architectures verified: `linux/amd64, linux/arm64` (native QEMU/noVNC smoke tests + Dive efficiency gate).
- Upstream tracking:
  - **dockur/windows:** `6.06` -> `6.06`
  - **qemus/qemu:** `7.50` -> `7.50`
  - **Base image:** `debian:13.8-slim` pinned at `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`
  - **Go builder:** `golang:1.27.4-trixie` pinned at `sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee`
  - `windows`: `Windows 11 (win11x64, build 26100.4349)`
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/fnxvm@sha256:83ce673973338a216196384be1b54615b3a79230657a0f5b7e0edea0b2c55490` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

---

## [6.06] — 2026-11-26

### Added
- Initial multi-architecture (`linux/amd64`, `linux/arm64`) **FNXVM** release on pinned **Debian 13.8 (`debian:13.8-slim`)**, combining generic QEMU/KVM runtime from `qemus/qemu` (`v7.50`) and Windows unattended installer from `dockur/windows` (`v6.06`).
- Dynamic runtime OS resolver (`fnxvm-resolve` and `RESOLVE_ONLY=1`) supporting `windows`, `haiku`, `freebsd`, `debian` (`DESKTOP=gnome` and `DESKTOP=kde`), `ubuntu` (latest LTS), `omarchy` (rolling Arch-based, no LTS), plus custom `BOOT=<url>` media.
- Fail-closed runtime integrity verification: SHA-256 checksum verification for all resolved Linux/BSD/Haiku/Omarchy ISOs, bundled offline vendor GPG keyrings (`gpgv`) for Debian, Ubuntu, and Omarchy, and default-on verification (`VERIFY=Y`) for Windows ESD/catalog downloads.
- From-source builds of `websocketd`, `boot-logo` (patched Go 1.27.4 toolchain, zero Go CVEs), and `udfread` (`libudfread` 1.2.0); `qemu.qmp` isolated without `python3-pip` in the runtime image; official Debian 13 `main` QEMU, OVMF, AAVMF, SeaBIOS, Passt, and swtpm packages.
- Real container `HEALTHCHECK` (`/usr/local/bin/fnxvm-healthcheck`) verifying the noVNC web viewer (or VNC port in headless mode) and live QEMU hypervisor state.
- Full daily supply-chain CI pipeline: Hadolint, Gitleaks, public-content check, native `amd64` + `arm64` smoke and resolver tests, Dive efficiency gate, Trivy and Grype 0-fixable-any-severity vulnerability gates, Syft SPDX + CycloneDX SBOMs, keyless Cosign OIDC signing, SLSA Build L3 provenance, OpenSSF Scorecard, Renovate, and dual publishing to Docker Hub and GHCR.
