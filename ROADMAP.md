# Threat Hunting Toolkit — Development Roadmap

> Roadmap for the standalone Python threat detection and security telemetry analysis toolkit.

---

# Current Status

## Latest Tagged Release

**v3.7.0**

The project continues to evolve beyond the latest tagged release.

## Completed Development Milestones

- **Block 24 — Physical Security Detection Framework**
  - Physical Security event analysis and detection.
  - Device-policy evaluation and attack-chain correlation.
  - Physical risk scoring.
  - JSON and HTML reporting integration.

- **Block 25 — Web Infrastructure Detection Framework**
  - Apache, Nginx, API Gateway, HAProxy, and WAF/CDN telemetry processing.
  - Web Infrastructure detection and correlation.
  - HTTP request and response metadata analysis.
  - JSON and HTML reporting integration.

- **CORE-01–CORE-09 — Core Reliability and Security Improvements**
  - HTTP header ingestion and pipeline routing corrections.
  - HTML escaping and sensitive-data redaction.
  - Event time preservation and deterministic risk scoring.
  - Parser hardening and IOC matching correctness.
  - Windows Event 4732 and 4688 semantic corrections.
  - Implemented, tested, and merged into `main`.

- **CORE-10 — Nmap Correlation Correctness**
  - Preserved distinct critical ports detected on the same host.
  - Preserved independent known-host and unknown-host findings.
  - Preserved independent observations across different scan intervals.
  - Restricted duplicate suppression to repeated references to the same SecurityEvent object.
  - Preserved observation provenance without inventing exact event timestamps.
  - Implementation merged in PR #14, commit `218060c`.
  - Post-merge regression: 1,425 passed.
  - Documentation PR #15 merged (`c05617e`).
  - Formally completed on December 7, 2026.

- **CORE-11 — TShark Protocol Export**
  - Corrected TShark protocol export using `_ws.col.protocol`.
  - Preserved legacy Wireshark CSV parsing compatibility.
  - Added unit and synthetic PCAP integration tests.
  - Verified protocol completeness on the 773-packet local sample.
  - Confirmed the effects of restored protocol values on network finding grouping.
  - Implementation PR #16 merged (`10a50c5`).
  - Post-merge regression: 1,430 passed (December 10, 2026).
  - Documentation PR #17 merged. CORE-11 formally completed.

- **CORE-12 — Web Detection Raw Log E2E Coverage & Hardening**
  - Expanded raw-log-to-finding end-to-end detection coverage across Apache, Nginx, API Gateway, HAProxy, and WAF/CDN.
  - Corrected five functional gaps affecting WebSocket metadata, server-port handling, Apache Web Shell findings, Nginx upstream failures, and HAProxy session affinity.
  - Added positive and negative security regression scenarios, including SSRF.
  - Implementation PR #18 merged into `main` (`34d3603`).
  - Post-merge Python 3.12 regression: 1,484 passed.
  - Documentation synchronization in progress; formal closure follows documentation merge and private roadmap update.

## Current Development Focus

**Latest Implemented Milestone — CORE-12: Web Detection Raw Log E2E Coverage & Hardening**

- Implementation merged through PR #18 (`34d3603`).
- Raw-log end-to-end coverage expanded across supported Web Infrastructure sources.
- Five functional integration gaps corrected.
- Post-merge regression: 1,484 passed.
- Documentation PR and private roadmap synchronization remain the final closure steps.

**Next Planned Stage — CORE-13: Quality Gates**

- Introduce pytest line and branch coverage reporting.
- Add lint and type checks.
- Add dependency and security checks.
- Establish measured baselines without arbitrary coverage thresholds.

**Subsequent Stage — CORE-14: Final Core Regression**

- Verify backward compatibility across existing detection pipelines.
- Validate reporting and security-sensitive behavior.
- Confirm the final Phase 0 acceptance criteria.

## Verified Development Baseline

- **Python:** 3.12
- **Automated tests:** 1,484 passed
- **Last verified main commit:** `34d3603`
- **Implementation milestone:** CORE-12, PR #18
- **GitHub Actions:** CORE-12 CI status not independently recorded in this documentation review
- **Execution model:** Local, configuration-driven telemetry analysis
- **Reports:** JSON and HTML

The verified regression results do not establish complete detection coverage or production readiness.

---

# Block 24 — Completed

## Physical Security Detection Framework

### Delivered

- USB, HID, storage, Bluetooth and workstation event detection
- Device-policy enforcement
- Physical attack-chain correlation
- Physical risk scoring
- Physical Security HTML reporting
- Physical Security JSON reporting
- Unit and integration test coverage

---

# Block 25 — Completed

## Web Infrastructure Detection Framework

### Foundation

- Normalized Web Infrastructure Event model
- Request ID and Trace ID support
- Virtual host, upstream and backend fields
- Response time and response size telemetry
- Safe handling and redaction of sensitive headers

### Apache

- Access Logs
- Error Logs
- Virtual Hosts
- Web Shell Detection

### Nginx

- Access Logs
- Error Logs
- Reverse Proxy Abuse
- Upstream Errors
- HTTP Method Abuse
- Directory Traversal
- Upload Abuse
- PHP Attacks

### API and Authentication

- Credential Stuffing and Brute Force
- Session Abuse
- Admin Endpoint Access
- API Gateway Logs
- API Resource Consumption
- Bot and Scraping Detection

### Reverse Proxy

- X-Forwarded-For
- Proxy Chains
- Backend Exposure
- Header Manipulation
- SSRF Indicators
- HTTP Request Smuggling Indicators
- Cache Poisoning Indicators

### Load Balancers

- Nginx Load Balancer
- HAProxy
- Session Abuse
- Rate Limit Bypass

### WAF and Protocol Telemetry

- WAF / CDN Event Normalization
- TLS Metadata
- HTTP/1.1 and HTTP/2 Metadata
- WebSocket Upgrade Events

### Web Correlation
- Apache + Nginx
- Firewall + Web
- IOC + Web
- Threat Intelligence + Web baseline matching
- Deep Threat Intelligence enrichment deferred to Block 26

### CORE-12 — Detection Validation and Hardening

- Expanded raw-log-to-finding integration coverage for supported Web Infrastructure parsers and detectors.
- WAF/CDN: preserved WebSocket Upgrade semantics and validated optional server-port metadata.
- Apache: preserved independent High and Critical Web Shell detection signals.
- Nginx: detected `no live upstreams` failures without requiring a specific backend address.
- HAProxy: supported optional precomputed SHA-256 session hashes in the extended log format for session-affinity analysis.
- SSRF: verified detection of internal URL targets from raw Nginx JSON logs.
- Added positive, negative, and malformed-input regression coverage.

**Security limitations:**
- HAProxy session hashes must originate from trusted logging infrastructure; valid hash syntax alone does not prove authenticity.
- Detection findings indicate observable suspicious behavior, not automatically confirmed exploitation or compromise.
- Unsupported telemetry formats and attack variants are not considered validated.

### Definition of Done

- Parsers, detectors and correlation pipeline integrated into `main.py`
- HTML and JSON reporting integrated
- Unit, integration and backward-compatibility tests added
- Full test suite passes
- README, CHANGELOG and roadmap updated
- Commit and push completed

---

# Block 26 — Planned

**Planning status:** Future development block. This is not the
currently active implementation stage. Work on this block remains
subject to the approved development sequence and scope review.

## Threat Intelligence Enrichment

**Scope:** Extend the existing IOC analysis capabilities of Threat Hunting Toolkit without introducing a continuously running threat intelligence platform.

### Existing Foundation

- Local IOC database stored in `data/ioc_database.json`.
- IOC loading and matching capabilities.
- IOC-based analysis integrated with detection and correlation workflows.

### Planned Improvements

- Improve IOC normalization and validation.
- Extend IOC matching and enrichment capabilities.
- Improve correlation between IOC matches and security findings.
- Improve threat intelligence context in JSON and HTML reports.
- Add unit and integration tests for new enrichment functionality.
- Document supported IOC formats, matching behavior, and limitations.

### Future Research

The following capabilities may be evaluated separately and are not committed deliverables of Block 26:

- STIX-based IOC import.
- TAXII and MISP interoperability.
- Optional ingestion of external threat intelligence data.
- Threat actor and campaign context based on supported evidence.

### Out of Scope

- Continuously running IOC synchronization services.
- Background feed schedulers.
- Centralized, multi-user threat intelligence management.
- Real-time threat intelligence infrastructure.
- Enterprise Threat Intelligence Platform development.

### Completion Criteria

- New enrichment capabilities integrate with the existing Toolkit execution model.
- Existing IOC matching behavior remains backward compatible.
- Automated tests validate new functionality and regression scenarios.
- Documentation and reporting accurately describe supported capabilities.


---

# Threat Hunting Toolkit — Completion Criteria

## Project Objective

Complete Threat Hunting Toolkit as a standalone, configuration-driven Python tool for security telemetry analysis, threat detection, event correlation, and investigation reporting.

The Toolkit is not intended to become an enterprise monitoring platform.

## Completion Checklist

- [ ] Complete the remaining approved CORE-13 and CORE-14 tasks.
- [x] Complete CORE-10 documentation closure (PR #15).
- [ ] Resolve critical defects identified during final regression testing.
- [ ] Verify that existing detection pipelines remain operational.
- [ ] Verify cross-domain correlation and IOC matching functionality.
- [ ] Validate JSON and HTML report generation.
- [ ] Verify sensitive-data redaction in supported reporting workflows.
- [ ] Execute the complete automated regression test suite successfully.
- [ ] Review and update README, ROADMAP, CHANGELOG, and relevant technical documentation.
- [ ] Complete a final review of project architecture, dependencies, and known limitations.
- [ ] Prepare and validate the final Toolkit release.

## Scope Control

Any additional feature must be evaluated against the agreed Toolkit scope before implementation.

Future research directions must not automatically become mandatory Toolkit completion requirements.

## Definition of Complete

Threat Hunting Toolkit may be considered complete when:

1. All agreed mandatory Toolkit functionality is implemented.
2. Critical regression tests pass.
3. Reports and documented execution workflows are validated.
4. Remaining known limitations are documented.
5. The final release is reviewed and approved.
