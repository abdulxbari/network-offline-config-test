# Changelog

## Unreleased

### Network map (worked out from the configs only)
- Results → Network map draws the uploaded routers, switches and firewalls. Devices are linked when their interfaces share a subnet; each device's other subnets, remote networks from static routes and the internet are drawn around it, with each device's open issues.
- Allowed flows: which networks the configs let reach which (less-trusted networks inwards, and out to the internet), with risky ones marked.
- Path trace: give a source and destination (address or network), protocol and port. The trace follows connected networks and routes hop by hop, applies zone policies or interface ACLs at each device, and names the rule that allows or blocks the traffic, with a link to its config line.
- Routing: routes per device and BGP neighbours, flagging neighbours without a password or key.
- Not modelled yet: NAT (beyond published servers), VPNs, policy-based routing, VRFs, layer-2 links. Nothing is sent on the network.

### Priorities (fix first)
- Results → Priorities ranks every open finding by a 0–100 score: severity for the device (40) + known exploitation and ease of use (25) + exposure (25) + device criticality (10). The drawer shows each part.
- Known exploited means listed in CISA KEV (from the bundled advisories). Configuration weaknesses score by how easy they are to use, from their CVSS vector. A weakness that is a step on an attack path scores at least 18 of 25.
- Exposure comes from the network map: reachable from the internet, from an untrusted zone such as guest Wi-Fi, or inside only. Management weaknesses count as internet-exposed only when management itself is reachable from the internet.
- Attack paths: the network map's risky flows with the weakness that allows each step, plus devices whose management or known-exploited service faces the internet. Each step says how many paths fixing it closes.
- No exploit-likelihood (EPSS) feed is used, because the tool works offline.

### Change validation
- Assess → Change validation checks a proposed configuration for a device before it is deployed. It uses the same checks and network model as a run. It reports findings the change would add or fix, traffic between networks it would newly allow or block, and a diff of the two configs with secrets masked and risky added lines marked.
- Gate policies: fail on new critical/high findings or newly allowed risky traffic (default), fail on anything new, or report only. The result carries an exit code (0 pass, 1 fail) for CI pipelines, called with an API token.
- Only a summary of each validation is kept (history on the page, audit log); the proposed file is not stored.

### Remediation
- Results → Remediation tracks every open finding: owner, due date and progress (open, in progress, ready to verify), with bulk changes and a timeline per finding (found, assigned, due date, notes, verified, reopened).
- Due dates follow per-severity rules (critical 7 days, high 30, medium 90, low 180, info 365 by default; admins can change them) unless set by hand. Overdue items are counted per owner.
- Proof of fix: a finding that is no longer present when an updated configuration is analysed is kept as **verified fixed**, with the date and its last evidence, instead of being removed. If it comes back in a later export, the same finding reopens with its history. A finding marked fixed by hand that is still present is reopened too.
- Export evidence (CSV): every tracked finding with owner, due date, first seen and verified date.

### Hardening baselines
- Standards → Baselines: upload a configuration your organisation has approved (a golden config). ABH2 proposes a rule per line: required, forbidden, a value rule (for example `exec-timeout {n} 0` with n at most 10, where 0 means no limit), or ignore. Names, addresses, descriptions, interface settings, banner text and anything holding a secret are proposed as ignore, and secrets are never stored.
- Rules can apply inside every block of a scope (such as each `line vty`) and can be regular expressions. A baseline applies to a platform, optionally limited to device roles and a hostname pattern. Each save creates a new version.
- Every assessment run checks devices against the baselines that apply: each deviation is a finding (ABH-BASE-001, mapped to PCI DSS 2.2.1, NIST CM-6 and ISO 27001 A.8.9) with the exact commands to fix it, so it appears in findings, priorities, remediation and reports. Change validation flags a proposed config that drifts from a baseline.
- The Deviations tab shows each device's score and deviations now, without waiting for a run, with a CSV evidence export. Baselines export and import as JSON files, for sharing between installations or for packs delivered later.

### Check builder
- Standards → Check builder lists the whole catalogue (built-in, known-vulnerability and custom checks) and lets your team write its own checks without code. Conditions: must or must not contain a line, must or must not match a pattern, or a number in a line at most, at least or exactly a value. Checks can be limited to platforms, roles and a block (such as each `line vty`).
- Severity is chosen or set from a CVSS v3.1 vector; checks map to compliance controls; fix text and commands are optional.
- Test a check on pasted text or on any device's uploaded configuration before saving.
- Custom checks (CUS-001…) run in every assessment like built-in checks: findings, compliance, priorities, remediation, reports and change validation. Edits are versioned; turning a check off or deleting it removes its findings (they are not counted as fixed).
- Export and import check packs (JSON) to share checks between installations.

### Frameworks
- Standards → Frameworks shows the built-in frameworks with how many testable controls are mapped to checks, and every control with the checks that test it.
- Add your own framework (your network standard, or a regional framework from the official text you're licensed to use): build it in the app or import a CSV of controls (id, title, section, checks, assessable), and map controls to any check, including custom checks. Procedural controls are marked as not testable from configurations.
- Custom frameworks work everywhere the built-in ones do: the assessment's framework step, compliance results, reports and search. Export to CSV; deleting one removes it from assessments that used it.
- Regional frameworks (NIS2, DORA, NCA ECC, SAMA, UAE IA, HIPAA, CIS Controls v8) are not bundled with invented control lists; they're listed as coming content packs.

### Config collectors
- Automation → Collectors import saved configuration files automatically: from a folder on the server, or a backup tool's Git working copy (Oxidized, RANCID), recording the commit. New and changed files are imported into the chosen assessment; a newer export replaces the device's old one so statuses carry over. Optionally an assessment run starts when something changed.
- Pull on a schedule (hourly, every 6 hours, daily, weekly) or when asked; each pull is recorded (files found, changed, imported, problems).
- Collectors read only inside the collector folder (`ABH2_COLLECTOR_ROOT`, mounted read-only from `ABH2_COLLECT_DIR`), never follow links out of it, skip `.git` internals and never run anything. They never touch devices. Admins manage collectors; auditors can pull.
- Label devices from a NetBox device export (CSV): site, and criticality from a column or tag.

### Integrations
- Administration → Integrations connects Jira (Cloud or Data Center: user + API token, or a personal access token) and ServiceNow (any table, default incident). Create a ticket from a finding in Remediation, for many findings at once, or automatically after each run for new findings at or above a chosen severity (up to 50 per run). Priorities and urgency follow the finding's severity; tickets include the evidence (secrets masked) and the fix.
- Ticket status is synced every 30 minutes or on demand: a closed ticket marks its finding "ready to verify", and the next run of the updated configuration proves the fix.
- SIEM: the audit log, new findings and run results are forwarded as syslog (RFC 5424, TLS/TCP/UDP) in CEF or JSON, to Splunk, Microsoft Sentinel's collector, QRadar or any receiver. A cursor means nothing is sent twice or lost across restarts; forwarding starts from when it's turned on.
- Only systems you name are contacted, from the ABH2 server. HTTPS is required unless plain HTTP is explicitly allowed; an internal CA can be trusted. Tokens and passwords are encrypted with the data key and never shown again. Test-connection buttons for each.

### Schedules, config changes and alerts
- Automation → Schedules and alerts: run an assessment every day, week or month at a set time (server time zone, `ABH2_TIMEZONE`). Each scheduled run re-analyses the current configurations with the latest checks and advisories and makes fresh reports.
- Config changes: whenever a newer export of a device replaces the previous one (uploaded or collected), what changed is recorded with secrets masked, along with how many findings it added and fixed.
- Alerts for new critical/high findings after a run, config changes, overdue fixes (a daily digest), failed runs and schedules, and collector errors. Channels: email through your mail relay (STARTTLS/TLS), Microsoft Teams, Slack, or any JSON webhook. Alerts are queued with the change that caused them and delivered within a minute, retried up to three times; the alert log shows what each channel received. Passwords and webhook addresses (which contain tokens) are stored encrypted.

### Fixes
- Findings whose config line moved in a newer export (SNMP communities) keep their status and history on re-upload, instead of being treated as new.
- The Info severity badge now has enough contrast in light mode.
- When a check stops running on a device (removed, turned off or no longer applicable), its findings are removed rather than counted as fixed.
- Network map flows list only the services that get through every device on the path. Before, a catch-all rule further along could make a narrow flow look wide open and risky.

The other new screens (remediation, baselines and so on) are previews with sample data until their backends are built.

## 1.1.0 (December 2026)

### Guided assessment
- The app is organised around one guided assessment: environment → upload and validate configs → frameworks → run (live progress and activity log) → results and reports. Every assessment resumes where it left off.
- Runs can be cancelled; every run is kept, its log can be reopened, and two runs can be compared (new, fixed and unchanged findings).
- Upload a .zip of exports. A newer export of a device that's already in the assessment replaces the old file and keeps finding statuses.
- Assessments can be renamed, archived and (admins) deleted.
- Bulk triage on Findings: set one status and reason on many findings at once.
- Search across devices, findings and controls (press `/`).
- A notice appears when a run finishes while you're elsewhere in the app.
- Accessibility fixes from an automated audit (axe) across all main screens; mobile layouts for the run screen.

### Reports
- Six templates: technical security audit, executive summary, compliance assessment, remediation plan, device hardening, and changes since the last assessment.
- Audit-grade structure: cover, document control (version history, distribution, approvals), contents with page numbers, scope and methodology, CVSS-based rating method, evidence register with SHA-256 hashes, tests performed.
- Document control in the app: drafts are marked "Draft · not for issue"; a colleague reviews and an admin approves (never the author); approval issues the next major version and records it in the document.
- Your organisation's name and logo on report covers, and a client logo per assessment.
- Zone-access diagrams per firewall, and trend charts across runs and earlier assessments.
- Preview the exact document in the app (HTML) or as PDF before exporting.

### Analysis
- Known-vulnerability checks: each device's software version is matched against a curated set of 15 vendor advisories (Cisco IOS XE and ASA, Fortinet FortiOS, Juniper Junos, Palo Alto PAN-OS; all on CISA's known-exploited list), verified against vendor advisories and NVD. The vulnerable feature (web UI, SSL-VPN, GlobalProtect…) is checked in the config. Admins can import newer advisory files offline.
- Six new checks: log timestamps, logging level, redundant time sources, local login fallback, default admin account names, SNMPv3 without encryption (29 configuration checks in total).
- Every check carries a CVSS v3.1 vector; scores and severities are calculated from it. Mark a device's business criticality to see CVSS environmental scores.
- FortiGate VDOMs and PAN-OS virtual systems are assessed as separate devices. Junos apply-groups are expanded.
- The exposure model applies outbound ACLs as well as inbound ones.

### Security
- Configurations are encrypted at rest (AES-256-GCM).
- Passwords, hashes, keys and SNMP communities are masked in findings, the source view and reports; admins can reveal a configuration, and each reveal is audited.
- Two-factor sign-in (authenticator app codes, recovery codes), optionally required for admins.
- Directory sign-in (LDAP / Active Directory) with roles from group membership.
- Personal API tokens for scripts and CI, optionally read-only.
- Data retention settings for reports, run logs and archived assessments.

### Operations
- A separate worker service runs assessments and report exports; scale it with `--scale worker=N`. Large exports no longer hold a request open.
- Interrupted runs are detected within a minute (heartbeat).
- Faster assessment list (the compliance catalogue is cached and run lookups are batched).
- Front-end unit and component tests (Vitest), a performance script, this changelog and a user guide.

### Upgrade notes
- `install.sh` adds `ABH2_DATA_KEY` to `.env`; existing configurations are encrypted on first start. Keep the key safe and separate from backups.
- Finding counts change after the first run on 1.1: new checks and known-vulnerability matches, and some severities move because they are now calculated from CVSS vectors (for example "guest network can reach internal networks" is now High, 8.2).

## 1.0.0 (December 2026)
First release: offline parsing of Cisco IOS / IOS XE / NX-OS / ASA, Fortinet FortiOS, Juniper Junos and Palo Alto PAN-OS; 23 checks; zone exposure; CIS, PCI DSS, NIST SP 800-53 and ISO 27001 mapping; executive and technical reports; offline installer.
