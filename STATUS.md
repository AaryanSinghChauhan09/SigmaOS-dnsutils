# SigmaOS-dnsutils — Status, Connections & AI Agent Development Rules

> **Last Inspected:** 2026-12-08 | **Component ID:** `sigmaos-dnsutils` | **License:** `GPL-3.0-or-later`

## 1. Current Working Status

- **Description:** DNS resolver toolkit: dig/host/nslookup over real DNS wire protocol
- **Working State:** **Implemented & Tested**
- **Component Metadata:** Name `SigmaOS-dnsutils` · Version `0.1.0` · Kind `component` · Category `unclassified`
- **Declared Maturity:** `Implemented` | **Active Registry (`COMPONENTS-ACTIVE.toml`):** No
- **Test Evidence:** cargo test
- **Next Milestone:** DNSSEC + TCP fallback
- **Primary Language & Build:** `Rust` (`Cargo.toml`)
- **Codebase Footprint:** 6 source file(s), 1109 non-empty LOC, 1 dedicated test file(s), Unit/Inline Tests: Yes
- **Rust Safety Guard:** Yes (`#![forbid(unsafe_code)]` present)
- **CI Workflows:** `component-ci.yml`
- **Git State:** Branch `main` · Remote `https://github.com/AaryanSinghChauhan09/SigmaOS-dnsutils.git` · Last Commit: `04a4955 (2026-12-08) chore: untrack target/ build artifacts, add .gitignore` · Dirty Paths: 2

## 2. Connection Status (SigmaOS Fleet Interconnectivity)

- **Provides:** `dig`, `host`, `nslookup`, `sigmaos-dns`
- **Consolidation / Suite Status:** Standalone (not part of a consolidated suite in `CONSOLIDATION.toml`)
- **Fleet Control Plane (`SigmaOS`):** `tools-sigmaos.sh` Present · `AGENTS.md` Present · `COMPONENTS.toml` Not Registered
- **GitHub Wiki Staging (`wiki/`):** Missing
- **Reverse Dependents (0):** None
- **Declared Dependencies (0, 0 unresolved):**
- None declared (`depends_on = []`).

## 3. AI Agent Rules for Future Development

### 3.1 Core SigmaOS Engineering Rules (Mandatory)

- **No Demo & No Stub:** Every scaffold or placeholder must be upgraded to real, tested, production-ready code. Never leave `todo!()`, `unimplemented!()`, or dummy outputs.
- **SigmaOS Identity Only:** Shipped code, comments, UI strings, and docs must carry SigmaOS identity only — never reference upstream/external project names in shipped code or UI.
- **Verification Gate:** Before marking any change done:
  - Enforce `#![forbid(unsafe_code)]` in crate root (`src/lib.rs` / `src/main.rs`).
  - Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build`, and `cargo test`.
- **Testing Standard (AAA + FIRST):** Write Fast, Isolated, Repeatable, Self-Validating, Timely tests using Arrange-Act-Assert, including deterministic failure-path tests.
- **Security & Git Hygiene:** Single `main` branch (feature branches only for tested work, merged after tests pass). Never commit secrets/keys/tokens; use env vars or SigmaOS secret manager. Maintain `GPL-3.0-or-later` licensing and SOLID/DRY/KISS/YAGNI principles.
- **Registry Sync:** Keep `COMPONENT.toml` truthful and run `make verify` in `SigmaOS` when changing `[contract]` `provides` or `depends_on`.

### 3.2 Domain-Specific Rules (Networking, VPN, Firewall, DNS & Protocols)

Architectural and reliability patterns inspired by mature open-source components in this domain:

- **Comparable Open-Source Inspirations:** WireGuard (minimalist cryptographic state machine); nftables & Unbound (rule compilation & validating DNS); Caddy & OpenSSH (privilege separation & automatic TLS/ACME).

- Treat all network bytes as untrusted: bound buffer allocations, enforce strict timeouts, and prevent amplification/DoS.
- Separate privileged socket/netlink binding from unprivileged protocol parsing.
- Use zero-copy slices/iterators where practical and avoid blocking async/event-loop threads.
- Test malformed packets, partial reads, connection resets, and TLS/auth failure paths deterministically.

## 4. Future Development Plan (Open-Source Inspired Roadmap)

### 4.1 Immediate Actions (Stabilize & Verify)

- [ ] Generate clean component documentation in `wiki/` and sync to the SigmaOS GitHub Wiki.
- [ ] Deliver declared next milestone: DNSSEC + TCP fallback.

### 4.2 Architecture & Feature Roadmap (Networking, VPN, Firewall, DNS & Protocols)

1. Harden protocol state machines with strict framing bounds, backpressure, and privilege-separated packet parsing (WireGuard/OpenSSH pattern).
2. Add fuzzing/property-based tests for malformed wire frames, partial reads, and TLS/key-rotation edge cases.
3. Integrate telemetry hooks and automated nftables/firewall policy verification.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Next milestone:** DNSSEC + TCP fallback
- **Test evidence:** cargo test
- Declared next milestone: DNSSEC + TCP fallback
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
