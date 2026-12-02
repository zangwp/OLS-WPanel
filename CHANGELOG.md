# Changelog

Repository maintenance changes are recorded in Git. Documentation, comments and
repository metadata updates do not require a new application version.

## v2.2.12 — 2026-12-02

- Preserve the site and panel backups needed for retry and recovery. Serialize maintenance and restore operations, clean up interrupted SQLite snapshots and unused generated maintenance pages, and report the original preflight failure when an update stops before installation.
- Protect saved alert and AI credentials, keep notification secrets out of errors, and validate the connection address for WordPress update downloads. Improve account reset and two-factor verification error handling.
- Use the same validated file handle throughout backup downloads and SQL restores, including when backups rotate. Keep file listings and searches consistent when directories are renamed.
- Clarify website maintenance, update scope, save failures, and stale firewall status. Improve mobile website and file controls, keyboard focus, SSL preflight, WordPress login choices, and dashboard trend labels.

Upgrade notes: keep a recent panel database backup, then update the panel and reload the browser. For a manual installation of this release, set the version in the verified installation guide to `v2.2.12` and use the signed assets for that version.

## v2.2.9 — 2026-12-02

- Use the configured SQLite database during installer repair and preserve its journal files and companion keys during recovery. Keep panel and background writes gated until upgrade or restore verification completes.
- Track database restores across interrupted requests and restarts, and validate the private staged backup without an additional full scan at the HTTP entry point.
- Protect OpenLiteSpeed upload buffers from temporary-file cleanup. Publish WordPress configuration and file-manager writes through private staging. Cross-site cut copies the selection and retains the source.
- Validate replacement TLS certificates against the site domains and private key, and allow automatic renewal of expired certificates.

Upgrade notes: keep a recent panel database backup before upgrading from v2.2.8. Run `o update` and sign in again when the panel confirms the new version is running.

## v2.2.8 — 2026-11-23

- Allow the LiteSpeed Cache installer to set ownership in its private staging directory. Exercise the production command policy in the plugin installation test.
- Prepare LiteSpeed Cache before requesting a certificate. Report incomplete site-creation rollback and record command-policy rejections in the panel log.
- Probe IPv4 and IPv6 separately in the installation summary. Distinguish interface addresses from administrator-configured public IPv4 and include that address in SSL preflight. Show DNS answers when the preflight cannot confirm the destination.

Upgrade notes: run `o update` and retry site creation. On OCI or another NAT-based host, optionally set `panel.public_ipv4` as described in the verified installation guide.

## v2.2.7 — 2026-11-09

- Validate WordPress passwordless login freshness against server-provided time and the full request duration measured with a monotonic browser clock. Avoid rejecting valid sixty-second tickets when the computer clock differs from the server.
- Preserve server-side expiry, one-time consumption, session/site/administrator binding, HTTPS destination validation and revocation on failed or cancelled authorization.
- Distinguish expired tickets, mismatched destinations and malformed responses with English and Simplified Chinese recovery messages.

Upgrade notes: run `o update`, reload the panel page and request a new sign-in ticket. No system clock, WordPress password or PHP change is required.

## v2.2.6 — 2026-10-27

- Poll live service status every 30 seconds only while Software management's runtime section and the browser tab are visible. Pause hidden views, resume with one current read and one polling chain, and discard late responses after leaving the view.
- Keep background refreshes silent and preserve each service's own action progress, so a routine status read does not briefly disable every service control. Retain explicit loading, unavailable-status and retry handling where a current observation is required.
- Cache service version strings for five minutes while continuing to read the live service snapshot. Explicit refresh bypasses that cache, and software mutations invalidate it so subsequent reads can observe changed versions.

Upgrade notes: run `o update` and reopen Software management. The change adjusts status polling, control responsiveness and version-read caching; opening the page does not install packages or restart services.

## v2.2.5 — 2026-10-27

- Reject mismatched PHP-bundled LSPHP package versions, checking both installed packages and proposed additions before extension installation. Require the executable and bundled binary modules to share the same package version; allow the architecture-independent `common` package a different Debian revision only when its upstream PHP patch matches. Keep independently versioned PECL extensions distinct.
- Recognize OPcache binary compatibility failures as an explicit runtime error with bounded, sanitized diagnostic details. Keep extension availability unknown when startup fails instead of reporting missing modules or a healthy runtime.
- Preserve installed PHP versions, administrator APT policy and other runtime branches. Retain the refusal to upgrade existing packages implicitly, disable OPcache to hide failures or switch websites to another PHP branch.

Upgrade notes: `o update` installs the panel's compatibility guard and clearer diagnostics; it does not align an already mismatched PHP installation. An affected branch needs its installed package versions checked and a branch-only APT repair plan reviewed before execution. Healthy runtime branches and their websites do not require a PHP switch or blanket system update.

## v2.2.4 — 2026-10-27

- Repair missing LSPHP extensions without treating APT's unused-package advisory as a package change. Preserve administrator preferences and the target release while planning, and apply installed-version constraints during both the preview and installation so compatible missing packages can be selected while installed packages remain unchanged.
- Inspect the managed WP-CLI PHAR with the installed LSPHP command-line runtime instead of relying on a system `php` interpreter. Preserve existing command files, download checksums and the refusal to overwrite an unrecognized installation.
- Refresh software observations after attempted repairs and report the result through the panel's operation log. Retain bounded commands, package-plan validation and independent per-action progress.

Upgrade notes: run `o update`, reopen Software management and refresh the runtime and tool status. Retry extension repair if extensions are still missing. This release does not switch website PHP versions, upgrade existing system packages automatically or require a system `php` package.

## v2.2.3 — 2026-10-21

- Resolve the current stable LiteSpeed Cache release from WordPress.org when provisioning a new site or installing the missing plugin. Check its minimum WordPress and PHP requirements against the site's actual versions, validate the exact plugin identity and version, and verify every archive file against WordPress.org's SHA-256 checksums before installation.
- Fall back to the pinned, SHA-256-verified LiteSpeed Cache 7.9.2 package when the current release cannot be selected or verified. The fallback must also satisfy the site's WordPress and PHP requirements and remain available for download; installation fails when neither package qualifies.
- Preserve existing LiteSpeed Cache installations and their settings. Keep explicit WordPress update controls and the supported LSPHP and MariaDB version branches unchanged.

Upgrade notes: the new selection policy applies when LiteSpeed Cache is missing. Updating the panel preserves plugins already installed on websites. Both the current release and the pinned fallback require an available download; this change adds no offline plugin cache, background updater, dependency or database migration.

## v2.2.2 — 2026-10-20

- Distinguish an inactive saved panel login suffix from external plugin ownership when WordPress reports its exact native login URL without plugin or login-hook evidence. Keep passwordless sign-in unavailable until the route is repaired.
- Add an explicit action to clear the panel's saved login suffix and manual override, disable passwordless sign-in and revoke unused authorizations even when an external plugin owns the entry. Preserve plugin settings and require the current panel password, configured MFA and unlocked website files.
- Preserve draft settings on canceled or failed recovery, reject duplicate submissions and ignore late responses after leaving the website. Retain post-save inspection, route verification and rollback.

Upgrade notes: reopen Website details → Overview → WordPress access after updating. An inactive panel suffix can be saved again or cleared through access settings. No new dependency, database migration, background worker or automatic login takeover is added.

## v2.2.1 — 2026-10-19

- Persist the latest manual security verification per website and check. Reopening the page or restarting the panel retains its result and timestamp without adding a background scan or an unbounded history.
- Display current configuration and runtime evidence separately from historical verification. Show relevant configuration changes, incomplete or failed checks, and unavailable history explicitly; historical success never overrides a current disabled protection, runtime error or file-lock maintenance state.
- Scope verification fingerprints to the relevant check inputs so unrelated website metadata does not invalidate prior observations. Report storage failures rather than silently losing completed checks.

Upgrade notes: creates a small SQLite table with one latest record per website and check, removed with its website. Earlier memory-only observations cannot be recovered. No new dependency, daemon or timer is added.

## v2.2.0 — 2026-10-18

- Pin each managed OpenLiteSpeed virtual host to its site's explicitly validated user and primary group. File-locked WordPress roots remain root-owned and read-only while other sites can still be created or reloaded.
- Read older generated PHP identities during registry rebuilds and retain script-free backup maintenance pages. Reject missing, inconsistent or privileged execution identities instead of inferring them from directory ownership.
- Return new backup-maintenance responses from their static context so real HTTP 503 responses include the required backup marker and `Cache-Control: no-store`. Preserve existing maintenance configuration bytes and journal fingerprints during identity registration and failed recovery retries.
- Report only actual configuration recovery failures, retain the underlying errors, and remove misleading `<nil>` failures and repeated application-error prefixes.
- Add native AMD64 and ARM64 OpenLiteSpeed/LSPHP runtime checks for three sites, earlier locked roots, separate PHP process identities, permitted uploads and rejected writes to protected roots. Keep configuration validation and rollback mandatory.

Upgrade notes: the existing startup configuration rebuild applies the identity fix to installed sites. No new resident worker, dependency, database migration or polling is added. Existing file-lock permissions and site content are preserved.

## v2.1.10 — 2026-10-18

- Isolate IP refresh progress from unrelated security settings and preserve drafts during refresh, failed-read retries and manual Googlebot imports. Keep updates bounded by the existing task polling limits.
- Correct shared progress labels across database, firewall, SSH, software and WordPress controls while retaining required operation locks. Scope independent website update-check switches to their own rows.
- Preserve unsaved settings, website, backup, alert, file and AI inputs when asynchronous operations complete. Serialize automatic-update preference saves, keep login credentials consistent across CSRF retries, and prevent duplicate task submissions or reuse of completed backup rebuild authorizations.
- Add deferred-response regression coverage for request isolation, stale responses, draft preservation, retries and duplicate submissions across the affected pages.

Upgrade notes: frontend interaction fixes only; no new dependency, background worker, endpoint or database migration. Existing protection rules, authentication requirements, task schedules and polling frequencies are retained.

## v2.1.9 — 2026-10-18

- Fix Cloudflare and Bing official range downloads being rejected by the command allowlist before any network request. Accept only the existing fixed official URLs and exact HTTPS-only, timeout-bounded download arguments; retain the general command restrictions.
- Cover the production fetch arguments against the real command policy and subprocess dispatcher, including rejection of altered protocols, URLs, timeouts and extra options.

Upgrade notes: no new dependency, worker or database migration. Existing range validation, cache rollback, WebAdmin read permissions and refresh schedules are preserved.

## v2.1.8 — 2026-10-18

- Fix automatic Cloudflare trusted proxies: the enabled built-in group now uses validated official ranges in the managed OpenLiteSpeed server ACL without a website binding. Fresh installations with automatic IP maintenance enabled queue an initial refresh when the cache is empty. Existing cached ranges are reconciled during upgrade.
- Report the actual Cloudflare configuration state and the completion of manual IP refresh tasks. Refreshing cached data preserves unsaved settings; missing data and incomplete configuration no longer appear healthy.
- Preserve scoped WebAdmin configuration read permissions across atomic config replacements, and repair existing managed configuration access at startup. Only the dedicated `lsadm` user receives access to required configuration files; private keys and website PHP users are excluded.
- Retain previous caches and exact trusted-proxy configuration on failed refreshes. No extra resident worker, package dependency, or high-frequency maintenance timer is added.

## v2.1.7 — 2026-10-18

- Allows explicitly selecting public access for WebAdmin, MariaDB and Redis ports. Their default closed or local-only access is retained; newly public management or data-service ports require confirmation that lists the affected ports before saving.
- Recomputes public exposure on the server, rejects unconfirmed changes before applying rules, and keeps existing management-connection verification and rollback. Unchanged verified public rules do not repeat the prompt, and closing access needs no public-exposure confirmation.
- Preserves draft edits when the confirmation is canceled and rejects stale previews. The legacy port-rule API retains explicit public-access confirmation, including canonicalized IPv4 and IPv6 zero-prefix networks.

Upgrade notes: no new dependency, background worker or database migration. Existing firewall settings and service listening addresses are preserved. Allowing a port does not start its service or bypass independent firewall rules or provider security groups.

## v2.1.6 — 2026-10-16

- Fixes the signed bootstrap rejecting valid installers after the descriptive header was translated. Installer identity now checks the first-line Bash interpreter directive while retaining Ed25519 signature, checksum, pinned key and exact release-version verification.
- Executes the real bootstrap verifier against signed copies of the actual installer in regression tests, including translated or absent descriptive comments and rejection of altered bytes, signatures, identities and manifests. CI and release runs require these verifier tests instead of silently skipping missing runtimes.

Upgrade notes: v2.1.5's `o update` bootstrap could stop before executing the main installer; this release restores that signed upgrade path. No panel feature, runtime dependency, worker or database migration changes.

## v2.1.5 — 2026-10-16

- Refreshes only server time and NTP status after requesting time synchronization. Unrelated account buttons remain enabled, and unsaved account, server, proxy, timezone and automatic-update inputs are preserved.
- Keeps the existing single delayed status check, cancels superseded reads and pending checks when leaving the page, and ignores late responses. Failed or malformed reads preserve the current form and status values.
- Includes the previously saved source-comment cleanup and English translations, with executable tokens and user-visible text preserved.

Upgrade notes: no new dependency, endpoint, background worker or database migration. Existing NTP synchronization behavior and request limits are retained; this change corrects the settings-page refresh interaction.

## v2.1.4 — 2026-10-15

- Bounds log-analysis aggregation across current and rotated files, releases unused ranking storage, and avoids retaining complete log lines through small result strings. High-cardinality scans return explicitly marked partial results when the aggregation budget is reached.
- Applies the existing local-only plugin API boundary before body parsing and maintenance checks, with a 64 KiB body limit and a 10-second read deadline. Site-key authentication and ordinary panel uploads retain their separate handling.
- Sends database-account creation passwords through stdin instead of process arguments, and prevents failed credential SQL from being echoed in errors.
- Registers rollback immediately after each website directory is created, so a later directory failure does not leave a new site path blocking retry. Existing directories are preserved.

Upgrade notes: no new dependency, background worker or database migration. The 30-minute historical cleanup schedule and existing monitoring, notification, backup, SSH and firewall behavior are retained. Log-analysis limits affect only on-demand report coverage, with partial results identified in the report.

## v2.1.3 — 2026-10-15

- Adjusts the shared background retention-cleanup interval from one hour to 30 minutes for monitoring history, account security history and WordPress security events. Sampling, log ingestion, notification dispatch and failure-retry cadences continue unchanged.
- Updates cadence and database-boundary regression coverage to verify 48 periodic sweeps per day, successful-retry deadlines and continued five-minute WordPress event ingestion between cleanups.

Upgrade notes: no new dependency or database migration. Retention durations remain 15 days for monitoring and 90 days for account/WordPress security history. During normal operation, expired rows may remain physically stored for about one additional 30-minute interval; failures or delayed workers can extend this. Existing real-time protection and account transaction limits are preserved.

## v2.1.2 — 2026-10-15

- Shares an hourly retention-cleanup schedule across monitoring history, account security history and WordPress security events. Existing sampling, log ingestion and notification dispatch cadences continue; failed cleanup retries on the next ordinary worker tick.
- Keeps expired account events out of notification dispatch and rechecks expiry before delivery, including events that expire while queued. Monitoring and account-history views retain their existing time boundaries.
- Reuses the existing panel-update cache reset and removes an unreferenced frontend GET-cache helper. Production page, plugin and branding assets retain their existing references.

Upgrade notes: no new dependency or database migration. Retention durations remain 15 days for monitoring and 90 days for account/WordPress security history. Expired rows may remain physically stored for about one additional hour during normal operation; database failures can delay deletion further. This reduces periodic cleanup attempts, not monitoring precision, and does not claim a measured reduction in VPS memory usage.

## v2.1.1 — 2026-10-15

- Simplifies the terminal home page to the panel version, service state, grouped login URLs and existing navigation. Keeps host/resource details under System information and preserves menu numbers and shortcut commands.
- Adds cyan headings and menu keys, spacing between address groups, and single-line menu entries with width-aware columns. Plain output, `NO_COLOR` and `TERM=dumb` remain supported; complete URLs are not truncated or hard-wrapped.
- Points abnormal panel service states or unavailable version data to the existing diagnostic entry.
- Adds `o report` and an advanced-menu entry for a copyable, plain-text diagnostic summary. Reuses bounded read-only health checks, exports only allowlisted fields and fixed statuses, and identifies unknown or incomplete observations without printing raw logs, credentials or identifying configuration.

Upgrade notes: no new dependency or database migration. Existing website, backup, SSH, firewall and signed-update behavior is preserved. The report describes local observations and does not verify public reachability or website requests.

## v2.1.0 — 2026-10-15

- Refreshes the terminal `o` home and maintenance pages with a local resource summary, consistent width and Chinese-label alignment, clearer action descriptions, and complete copyable login URLs. Preserves menu numbers and existing shortcut commands.
- Adds `o processes` with bounded, read-only short-interval CPU and resident-memory rankings. Handles disappearing processes and incomplete observations without exposing command lines or environment variables.
- Adds `o health` to summarize core services, disk/inode capacity, package state and local route/DNS configuration, with explicit unknown states and suggested next steps. Checks do not apply repairs or initialize the database.
- Opens the system-update progress view after starting a background update. Clarifies cleanup measurements, settings effects, SSH confirmation steps, credential-reset scope and maintenance-history outcomes.

Upgrade notes: no new dependency or database migration. Existing website, backup, SSH, firewall and signed-update behavior is preserved. Process CPU is per core and may exceed 100%; health checks describe local observations, not a public reachability guarantee.

## v2.0.14 — 2026-10-15

- Rejects redirects from managed WordPress cron requests instead of recording an unexecuted job as successful. Daily backup schedules keep their local calendar time across daylight-saving transitions.
- Tracks automatic-backup enablement so websites that have never completed a backup are reported after the initial grace period. Existing overdue-backup alerts remain available.
- Exports a complete local whole-site backup as a streamed archive containing website files, the database, a portable recovery manifest and SHA-256 checksums. Documents verification and recovery boundaries; whole-site points remain local-only until exported.
- Makes PHP runtime and service-read failures visible with independent retry controls, retaining clearly marked previous results. Improves form labels, empty-state navigation, directory retry, narrow-screen database lists and long domain names.
- Bounds file-list and search reads, limits OOM journal collection, and avoids repeatedly scanning already-cleaned update artifacts. Shares dashboard history queries within each collection minute while preserving actual sampled peaks.
- Applies AI history retention after failed as well as successful requests, preserving pending/running diagnoses. Aligns the README with WordPress-only website creation.

Upgrade notes: adds three idempotent maintenance-tracking tables and backup-setting triggers (schema 1.0.79). No new dependency is required. Existing enabled sites without a successful automatic backup receive an initial grace period after upgrade. A complete backup export contains sensitive website data and should be stored securely on another device; automatic cross-VPS import is not provided.

## v2.0.13 — 2026-10-15

- Fixes SSH port confirmation treating an absent transient rollback service as a stop failure. Verifies task cancellation and final configuration before persistence while retaining the new-session verification requirement.
- Reconciles SSH confirmation failures against the matching change, actual listener, configuration and firewall state. Retires verified terminal state, keeps uncertain outcomes protected, and explains verification in three steps with a copyable command.
- Confirms temporary access policies on the current page after a fresh status request, without requiring another browser session. Keeps matching-change checks, management-source protection and timeout rollback.

## v2.0.12 — 2026-10-15

- Verifies transient rollback timers, services and queued jobs individually before confirming access-policy saves. Reconciles obsolete tasks only after the previous policy is verified restored, and includes both timer/service units in SSH migration guards.
- Recovers the matching confirmation state after failures and page reloads, keeping unknown results locked with read-only observations and an explicit guarded recovery action instead of showing an obsolete confirmation form.
- Adds mandatory real-systemd lifecycle acceptance to native amd64/arm64 CI and release verification using isolated temporary test units.

## v2.0.11 — 2026-10-15

- Scopes access-policy preview fingerprints to the table being replaced, the selected rules and management endpoints. Independent bans and traffic-updated sets no longer prevent saving an unchanged access draft.
- Identifies stale previews rejected before application, retaining the draft and showing a single accurate message without rollback advice. Keeps uncertain network failures on the existing recovery path.

## v2.0.10 — 2026-10-15

- Fixes first-time SSH port migration preflight by checking dual-port creation and final replacement in a single read-only nftables transaction. Retains verified confirmation, timeout rollback and reverse migration to port 22.
- Refreshes the access policy after panel-managed SSH changes, detects external port changes on refresh, and pauses stale drafts for review. Prioritizes observed SSH listeners and rejects obsolete asynchronous responses and previews without automatically changing firewall access or cloud security groups.

## v2.0.9 — 2026-10-14

- Displays the installed version in the top bar as a static badge, removing the update-page link and its hover/focus styles. Keeps update controls in panel settings.

## v2.0.8 — 2026-10-14

- Shows a dotted placeholder for saved Cloudflare tokens while keeping the input empty and retaining the original token on blank saves.
- Makes Cloudflare sync details easier to read with semantic status badges, larger values and a separate hostname row.
- Moves Rule ID and Zone ID into a closed technical disclosure, masking them until explicitly revealed and concealing them again on close, navigation and reload.

## v2.0.7 — 2026-10-14

- Limits saving and disabled feedback to the credential form being submitted. Keeps the other account button unchanged and explains attempts to save a second account change while the first is pending.
- Reports credential-save errors once while retaining entered credentials for retry. Keeps password, MFA and concurrent-change protections unchanged.

## v2.0.6 — 2026-10-13

- Adds custom questions and optional issue descriptions to AI diagnostics, retaining common issue shortcuts and the original question in follow-up sessions. Uses the existing read-only collection and redaction path without a database migration.
- Refreshes dashboard server metrics and history every 30 seconds, cancels obsolete requests, and shows chart and sample times in the browser's time zone.
- Separates credential-save button feedback and makes Cloudflare operation results easier to read. Masks the Account ID by default and allows temporary display of newly entered tokens without returning saved tokens.

## v2.0.5 — 2026-10-13

- Completes missing extensions for a selected installed PHP version using simulated, version-pinned package additions. Preserves existing configuration and website versions; checks extensions before creating or switching a website.
- Moves uninstalled PHP versions into an optional section and explains unused runtimes without installing their extensions automatically.
- Uses native MariaDB client commands when MySQL compatibility names are absent, keeping backup checks, exports and restores consistent.
- Uses a light blue WordPress type badge and a version link in the header. Clarifies external login-plugin restrictions and prevents unsupported passwordless-login settings.

## v2.0.4 — 2026-10-13

- Simplifies website creation to WordPress only, removing the generic PHP selector and its unused form fields. Existing PHP websites remain manageable.

## v2.0.3 — 2026-10-13

- Displays fresh-install browser and panel credentials in two separate tables, with complete login URLs on independent lines. Repair keeps existing credentials private.
- Simplifies software management and corrects LiteSpeed PHP configuration, extension and backup-client checks. Compression settings that cannot be read remain unknown.
- Preserves SSH backup host identities during connection tests, rejects changed keys, and bounds SSH/S3 tests by request cancellation and timeouts.
- Reports database, backup, security-event and cron read failures accurately; unavailable websites suspend tasks. Prevents duplicate website creation and uses cryptographic password generation.
- Protects settings from default-value overwrites after failed reads, avoids false low-risk log reports, and supports root SSH verification without sudo.

Upgrade notes: no database migration or new third-party dependency is added. Existing repair installations do not automatically install missing packages; software management can repair required backup tools. Remote database backup retention remains separate from local retention.

## v2.0.2 — 2026-10-12

- Skips optional recommended packages during fresh installation while retaining WordPress PDF rendering, fonts and Fail2ban file monitoring dependencies explicitly.
- Reports installation stage and total elapsed time, and identifies the interrupted stage on failure using Bash's built-in timer.
- Groups fresh-install credentials in a compact table, with complete login URLs and a narrow-terminal fallback. Repair does not reprint passwords.

## v2.0.1 — 2026-10-12

- Adds bounded, cached LSPHP extension and OPcache configuration checks, backup dependency checks and cron service status. Failed probes remain unknown; CLI probes do not claim to measure live website-worker cache statistics.
- Repairs only missing backup tools through an allowlisted, simulated and version-pinned APT plan. Rejects plans that alter installed packages and preserves server-owned installation work when a browser navigates away.
- Rebuilds detached PHP OPcache through the managed restart marker instead of assuming an OpenLiteSpeed restart clears worker caches. Preserves unsaved performance settings during refresh.
- Saves ordinary inbound-port changes directly when existing SSH and panel access remain covered. Retains timed confirmation for management-access restrictions; makes SSH port entry independent of the initial policy step while retaining new-session verification and rollback.
- Removes mail inbound-port shortcuts and explains SMTP sender, authorization code and administrator recipient settings. Alert delivery uses outbound SMTP connections.

Upgrade notes: no database migration is added. Existing backup retention and custom port rules are preserved. Environment probes and local preview checks do not replace target-VPS SSH, firewall, package installation or SMTP delivery verification. See [operations and recovery](docs/operations-and-recovery.md).

## v2.0.0 — 2026-10-12

- Audits every panel module and fixes stale responses, hidden WordPress table rendering, settings component request isolation, lost update responses and misleading failure/duration states. Preserves persistent task tracking after navigation and refresh.
- Imports database restores through owned, schema-limited identities instead of interpreting uploaded SQL as root. Validates grants and current identity before clearing data, rebinds DEFINER objects and retains existing rollback copies. Escapes wildcard schema names for newly created or migrated database accounts; historical accounts are not silently revoked.
- Serializes independent database backups with same-site restoration. Allows administrator safety backups to inherit only the current operation's private in-memory ownership. Coordinates queued/site work, panel updates, panel database restore and bounded shutdown admission.
- Preserves quotes, backslashes, Unicode and dollar signs in custom database passwords, rejects invalid text before writing configuration, returns a fixed mask, and reports started-client failure as unconfirmed rather than claiming rollback.
- Bounds dashboard responses to 1200 actual peak/valley samples with real timestamps and server timezone. Adds shared resource/metadata caches and in-flight merging, lazy settings reads, idle worker wakeups/backoff, bounded availability monitoring, process probes and log scans.
- Pins remote-import connections to validated resolved addresses with bounded IPv4/IPv6 fallback. Reads bounded login/MFA request bodies outside the authentication lock. Treats WP-Cron HTTP errors as failures and displays actual ban durations and truncated log details.

Upgrade notes: no database migration is added and existing retention settings are preserved. Independent database/file archives remain separate; whole-site backup points and restore safety copies still require explicit local management. Retain panel configuration, database and separate MFA/Cloudflare keys before updating. Restores requiring unsupported privileges fail instead of retrying as root; locked importer identities referenced by restored DEFINER objects are retained. A password command whose result is unconfirmed requires database/website connection reconciliation. Native Linux CI and signed release verification do not replace a restore rehearsal or external-service checks on the target VPS. See [module audit](docs/v2.0-audit.md) and [operations and recovery](docs/operations-and-recovery.md).

## v1.21.7 — 2026-10-11

- Creates an owned Cloudflare standby rule for an enabled website even when the shared website blacklist is empty. Its exact hostname scope and contradictory `ssl and not ssl` condition match no requests. The same rule ID transitions between standby and active IP blocking; explicit disable or website cleanup removes the owned rule.
- Validates the complete registered hostname and Zone coverage before creating an empty rule. Retains ownership, applied/pending expression fingerprints and uncertain-response recovery checks without modifying administrator rules or adding fabricated blocked IPs.
- Displays the rule ID and current website-ban count. Distinguishes a created standby rule, pending changes, unknown counts and failed writes; a read-only connection test does not claim that rule creation succeeded. Older empty synchronizations without a rule ID are shown as pending until reconciled.
- Adds lifecycle, permission-failure, interrupted-response and UI-state regression coverage, including stale responses and malformed status data.

Upgrade notes: no database migration is added. Each enabled website uses one Zone custom-rule slot even with no blocked IPs. After updating, save the website's Cloudflare settings and use Sync now to create or reconcile its rule. A confirmed rule write does not verify DNS proxying or actual request blocking. Token permissions remain Zone Read and Zone WAF Edit; SSH, panel-login and manual server bans remain outside website synchronization.

## v1.21.6 — 2026-10-11

- Adds immediate whole-site backup and restoration using paired, checksummed database and file components under one backup ID. Uses a controlled maintenance window to pause managed writes, locks the database account and freezes the file tree; refuses unsupported or uncertain states instead of combining independent archives by timestamp.
- Retains private pre-restore copies of both components and a persistent operation journal. A failed restore rolls both components back; incomplete or unconfirmed recovery keeps maintenance active. Access recovery validates the current journal and never reports an interrupted restore as successful.
- Serializes file mutations and backups, including file-manager writes and remote imports. Prevents website deletion or main-domain changes while whole-site backup or recovery data remain, or their state cannot be verified. Checks existing migration protection before inspecting backup paths so migrating sites retain the correct blocking reason.
- Fixes double gzip compression of whole-site database exports. Adds a real subprocess roundtrip through export, decompression and restore input, plus failed-export and cancellation cleanup coverage.
- Adds immediate full-file backup without creating a scheduled task. Aligns database and file backup selectors, metadata and actions, improves mobile layout, and places database backup actions on one row with deletion separated. Clarifies that showing five database backups is a display limit; configured retention counts manual and automatic backups together.
- Uses bright blue, orange and green for dashboard resource curves and corresponding legends and progress bars. Lists the two required Cloudflare Token zone permissions separately and clarifies resource scope and existing additional permissions.

Upgrade notes: no database migration is added. Whole-site backup points and restore safety copies are local only, without automatic rotation or legacy remote synchronization; delete old backup points explicitly. Independent database and file archives remain separate versions. Linux CI and local regression checks do not substitute for a restore rehearsal on the target VPS. See the operations and recovery guide for supported configurations and maintenance recovery.

## v1.21.5 — 2026-10-10

- Places each website's database and file backups side by side, with independent version selection, timestamps, download, deletion and restore actions. Database and file archives are not presented as a shared snapshot. Sites without backups retain links to immediate backup and task management.
- Adds asynchronous restoration of registered local full-file archives. Validates archive paths, types, gzip integrity, size limits, disk headroom and WordPress structure before Linux atomic directory exchange; preserves current configuration and panel management code, verifies current permissions and keeps a private pre-restore copy and journal. Failed validation retains the current tree, and failed rollback invalidates stale file-protection evidence. Legacy media increments and remote-only files are explicitly excluded from whole-site restoration.
- Prevents duplicate database/file restores for one website, resumes active task polling after page reload and treats uncertain or inconsistent results as unconfirmed. Rechecks database ownership and persistent update, migration and maintenance state before destructive database work while retaining dedicated update-failure rollback.
- Preserves existing panel database backups when multiple backups are created within the same second. Missing local file baselines force a new full backup; errors preserve the existing chain, and explicit baseline deletion clears the incremental marker under the shared backup lock.
- Corrects WordPress update-policy verification so file modification restrictions do not imply disabled update discovery. Clarifies PHP resource metrics, database retention scope, media-only increments and panel backup management.

Upgrade notes: no database migration is added. File restoration changes files independently of database restoration and retains current wp-config.php. Verify website behavior and clear runtime/CDN caches as needed; restoration does not automatically restart every website. Use the signed update flow and retain existing configuration and private-key backups.

## v1.21.4 — 2026-10-10

- Uses applied file-protection results, recent availability checks and WordPress inventory samples as dated security evidence. Saved configuration, completed checks and verified request protection remain distinct. Items without an isolated verification action use relevant settings, alerts, check results or backup links instead of asking users to click a missing Verify button.
- Shows confirmed file-protection coverage of the WordPress editor in the security summary and hides the duplicate editor checkbox and Save action. Retains the independent editor setting for use outside file protection; unfinished, failed, unknown or temporarily unlocked protection does not claim coverage.
- Reads actual file-lock flags separately from temporary-maintenance authorization, preserves unlock and relock-failure states even when the lock flag is cleared, and prevents older core-policy verification cache entries from overriding an active or uncertain lock lifecycle. Maintenance transitions invalidate the page's previous evidence, failed reads remove stale file coverage, and delayed responses cannot restore it. Unchanged maintenance polls do not repeat security probes.
- Reports availability checks using their actual HTTP result and collection time, and WordPress anomaly monitoring using the latest inventory success or failure. Pending, stale, changed-setting and disabled-alert states remain explicit; a successful sample does not claim that a site has no anomalies or that every protection is effective.
- Replaces the dashboard's purple memory and green load curves with muted warm-gold and brick-red colors. Keeps CPU blue and matches each metric's chart, legend and related progress-bar colors.

Upgrade notes: no database migration is introduced. After updating, review Website security for current application results, maintenance state and evidence times. Availability observations are process-local, so a panel restart shows a pending check until the existing scheduler collects a new sample.

## v1.21.3 — 2026-10-10

- Uses the current authenticated panel session for enabled WordPress passwordless sign-in. A single administrator opens directly in a new tab; multiple administrators require an account selection. Settings changes still require the panel password and configured MFA, and expired or revoked sessions cannot issue authorization.
- Replaces green website domain links with muted blue and a slightly darker hover/focus state. Fixes low-contrast warning text in file protection and panel settings, and gives Unban actions a pale blue background with readable blue text.
- Keeps backup-policy table headings on one line, improves column sizing and contained scrolling, and aligns the scheduled-task action header with Website settings while keeping Delete at the right edge.
- Explains why disabled security checks hide verification and why file locks, monitoring and backups require applied-state, execution-record or restoration checks rather than a dedicated Verify action.
- Adds draft removal at the end of custom port-policy rows while protecting built-in services, detected listeners and legacy records. Provides one Save settings entry with review, temporary application and explicit connection confirmation in a shared action area. Expired confirmations remain locked until the same change is confirmed saved or the original rules are verified restored; successful status requests alone do not unlock editing.
- Clarifies SSH port replacement and its prerequisites, labels the empty port field with a localized example, and aligns the form. The Apply new port and verify action explains that confirmation saves the change permanently; only unconfirmed changes automatically recover. Moves existing legacy firewall records into an advanced disclosure shown only when records exist.
- Explains that SMTP notifications use outbound connections and do not require inbound mail-port rules in Port Access Policy.
- Automatically adds IPv6 HTTP/HTTPS listeners on hosts with a usable public IPv6 address, default route and kernel socket support. Fresh installs, managed website updates and upgrade step `1.0.75` reuse existing domain, alias and certificate mappings. Optional IPv6 failures fall back to validated IPv4, and actual wildcard listeners are checked locally after restart. DNS and cloud firewall settings remain administrator-managed.
- Simplifies newly generated website index files to `index.php,index.html`, preserving the WordPress entry point and HTML homepage support.
- Restricts managed website and listener HTTPS protocols to TLS 1.2/1.3. Retains each website's saved PHP child limit during configuration regeneration, verifies IPv4 HTTP/HTTPS listeners after optional IPv6 fallback, and enforces the existing seven-version limit for automatic virtual-host configuration backups.
- Prepares missing standard WordPress permalink rules before the first OpenLiteSpeed load of a new site. Existing package rules and existing, imported or reinstalled websites remain intact.
- Connects explicitly enabled CDN proxy ranges to the server accessControl allow directive that OpenLiteSpeed actually reads. Preserves existing rules and file metadata, refuses ambiguous or manually changed ACLs and trust additions with server deny rules, and reports incomplete restoration. Upgrade step `1.0.76` reconciles recognized, already running managed services.
- Cleans bundled Akismet, Hello Dolly and unused default themes after a fresh WordPress installation from a recorded official download. Keeps the active theme and its required parent, custom content and necessary plugins. Custom uploads and existing sites are not cleaned.
- Adds optional Cloudflare WAF synchronization in each website's security page, with separate accounts and encrypted API credentials. Automatically identifies the website's Zone from its Account ID and API Token, and includes registered aliases and `www` in the website's owned rule. Reports aliases outside the authorized Zone instead of claiming complete coverage. Reconciles shared website bans, preserves administrator rules, and reports permission, capacity and ownership failures. SSH, panel and ambiguous manual bans are excluded; existing websites remain disabled until deliberately configured.
- Separates trusted Cloudflare proxy ranges from Google/Bing crawler identification data. Crawler data no longer automatically exempts website Fail2ban bans. Includes the separate Cloudflare credential key in private repair snapshots and documents database/remote-rule recovery boundaries.
- Simplifies CDN visitor-IP settings with a built-in Cloudflare cache summary, readable explanations and a collapsed form for other providers. Exposes manual IP-data refresh and an independently saved weekly update schedule.
- Rejects empty, malformed or invalid Bingbot prefix responses and retains previously validated crawler data when the official source cannot provide a usable list.
- Prevents WordPress-only bans from suppressing independent panel login and scan protection. Fails SSH port confirmation when listener information is unavailable or incomplete.
- Verifies that OLS HTTP/HTTPS listener sockets belong to the managed executable, including during installation and IPv4 fallback, instead of accepting sockets owned by another service.
- Requires Cloudflare synchronization to be disabled and owned rules cleaned before website deletion. Empty website blacklists can remove the saved owned rule even if current aliases are invalid; foreign or modified rules remain protected.
- Keeps saved monitoring state tied to the submitted values when the form changes during a request.
- Updates the pinned Go toolchain to 1.26.9 and golang.org/x/net to 0.60.0, including required dependency updates and release checks, to address published standard-library and HTTP/2 advisories.

## v1.21.2 — 2026-10-10

- Consolidates WordPress access into one section, distinguishes ordinary login from panel-authorized sign-in without a website password, and retains panel password/MFA confirmation and the initial setup wizard. Fixes single-administrator selection and cancels pending authorization when leaving the page.
- Recognizes three specific LiteSpeed Cache login observers instead of treating them as authentication conflicts. Exact hook, class, method and plugin source checks preserve the refusal of unknown authentication and MFA handlers. Existing authorized sites must save their access settings again to refresh the managed bridge.
- Refines website lists with green domain links, aligned labeled states and balanced action spacing. Gives security groups clearer headers and lets expanded evidence use the available width, while retaining mobile wrapping.
- Links online and anomaly monitoring directly to their settings and results, and explains how availability failures, recovery and WordPress changes appear in Alerts.
- Allows deletion of disabled panel WP-Cron schedules with confirmation and duplicate-submission protection. WordPress internal events and user-managed configuration remain intact.

## v1.21.1 — 2026-10-09

- Refines website list column widths, labels file locks and file actions explicitly, and centers the More menu arrow. Section menus scroll with page content, while the dashboard introduction uses the available desktop width and wraps on smaller screens.
- Opens the detected WordPress login or installation address in a new tab from the main access action. Removes duplicate login buttons and the manual-address input, retains custom login suffixes, and keeps optional authorized sign-in inside advanced settings. Existing manual overrides remain effective until an explicitly confirmed settings save clears them.
- Shows healthy cache configuration states in green without conflating saved configuration with actual cache hits or Redis connectivity. Replaces tall website-security cards with compact grouped rows, expandable evidence and a single per-item verification action.
- Separates port access policy, listening details and legacy compatibility rules. Preserves unsaved policy drafts during background refreshes, rechecks compatibility operations after confirmation, and prevents overlapping submissions. Active main policies leave compatibility rules read-only; manual connection verification and rollback remain required.
- Treats deliberately canceled requests as normal navigation instead of displaying raw AbortError messages. Cancels obsolete log reads, prevents stale responses from replacing the current log, and displays distinct loading and failure states.
- Clarifies that performance inputs show current configuration values, with recommendations available separately. Backup retention defaults and the initial AI diagnosis categories are unchanged.

Upgrade notes: update through the signed installer or panel update flow. No database migration or retention change is introduced. Existing WordPress access protections and password/MFA confirmations remain in place; preserve configuration, database and MFA-key backups.

## v1.21.0 — 2026-10-09

- Rebuilds the website registry with readable site identities, five grouped columns, search and status filters, responsive layouts and accessible Manage/Files/More actions. Keeps disabled and hovered action labels readable.
- Removes the extra WordPress server-cache switch. The plugin owns page-cache policy; the panel separately reports managed OpenLiteSpeed configuration, plugin options, Redis configuration and anonymous origin cache-hit evidence. Legacy cache flags cannot enable indiscriminate WordPress public caching.
- Adds per-item website security verification, setting shortcuts and dated evidence. Distinguishes runtime component readiness, isolated WordPress core policy checks and verified requests; failed checks clear stale success claims.
- Adds opt-in WordPress administrator sign-in using 60-second single-use authorization, panel password/MFA confirmation, session and site binding, and a Unix-socket broker. Detects actual plugin-managed login URLs, supports same-site manual button destinations and optional custom login suffixes with verification and rollback. Preserves the initial WordPress setup wizard and declines conflicting authentication plugins.

- Removes duplicate Alpine initialization and background reads for unopened website tabs. Renders the static navigation shell immediately, precomputes page-specific translations and reuses versioned public assets; maintenance polling pauses outside its tab and canceled reads cannot restore hidden passwords.
- Bounds WordPress inspection and sign-in operations, removes a redundant security-status probe round, and requires real PHP regressions in both native architectures before publication.

Upgrade notes: WordPress authorized sign-in remains disabled by default and requires deliberate configuration and panel password/MFA confirmation. Use ordinary login for unverified custom authentication plugins. Review the [access and cache guide](docs/wordpress-access-and-cache.md); preserve existing configuration, database and MFA-key backups.

## v1.20.0 — 2026-10-09

- Adds a dedicated Website security workspace with 14 independently reported checks. Saved settings remain distinct from verified enforcement; unavailable files, services or evidence never imply that protection is active. Harmless loopback HEAD checks verify sensitive-file, upload-PHP and disabled XML-RPC rules without generating login failures or SQL attack requests.
- Connects XML-RPC settings and narrow URL/query SQL-injection protection to native OpenLiteSpeed rules before redirects and WordPress rewrites. Preserves ACME challenges and normal core searches, retains minimal security logging when ordinary access logging is disabled, and uses server-generated denial markers for SQLi Fail2ban matching.
- Records real WordPress authentication failures through a bounded native hook and dedicated log, without recording usernames or passwords. Installs the hook for new, reinstalled and upgraded sites; preserves it through domain migration and rollback, and verifies that the running login jail monitors the exact site log before reporting confirmed protection.
- Separates access, login and legacy security-log ingestion cursors, committing events and positions atomically. Handles rotation, truncation, partial records and retries; rejects unsafe log files and parent directories, preserves the original connection peer, and excludes only trusted local verification requests from security events.
- Reads LiteSpeed Cache page-cache and Redis object-cache settings from the active WordPress configuration instead of stale panel flags. Distinguishes unsupported, unconfigured and failed checks, and preserves legitimate WP_CACHE changes while migrating old panel overrides.
- Simplifies website tables into grouped status columns and Details/Files/More actions. Adds keyboard-accessible overflow menus and mobile positioning, clearer security controls, consistent bilingual labels, and deferred page scripts without an artificial navigation delay.
- Repairs panel HTTP-01 challenge routing through a public OpenLiteSpeed document root without exposing private configuration directories. Improves DNS/reachability error messages, certificate controls and settings layout, and shares the actual panel listening port with access-policy and terminal inspection.

Upgrade notes: back up the panel database, configuration and separate MFA encryption key before updating. Startup installs the WordPress login-audit baseline and rebuilds managed virtual hosts. Confirm results in Website security after the update; configured rules without reliable live evidence remain unverified. SQLi protection covers narrow URL/query patterns, not POST/JSON request bodies or a complete WAF. The matching signed GitHub Release must be verified before deploying the short installation entry.

## v1.19.0 — 2026-10-08

- Adds a locally generated QR code to TOTP enrollment while retaining manual secret entry. Restores a centered login form with a dark background and translucent card, and removes quotation text from login success messages.
- Makes the web Server information page read-only, separates IPv4 and IPv6 addresses, and removes its host-maintenance forms and write APIs. DNS, Swap and system maintenance are available through the SSH `o` / `O` menu.
- Adds verified custom DNS and ordinary resolv.conf management with explicit takeover, a private original snapshot, preserved permissions and immutable state, and restoration. Externally managed resolvers remain read-only; failed probes or transaction verification prevent unsafe writes.
- Strengthens Swap creation, resize and removal with full temporary-space checks, independent command deadlines, activation readback and rollback of the original file and settings. Preserves partitions, zram, unmarked files and system swappiness on removal, and shows unknown workload or available-memory readings explicitly.
- Adds terminal port/firewall inspection, service logs, BBR status, disk/inode and APT health checks, dependency checks, hostname settings and independent maintenance history. SSH port changes reuse new-session confirmation and the existing automatic rollback watchdog.
- Corrects maintenance failure exit codes, diagnostic results, update-started messages and login URLs. Update checks distinguish the installed version, latest GitHub release and signed short-entry target; downloaded lifecycle scripts show their actual version and refuse downgrades.
- Preserves active time-sync providers, detects conflicting providers, supports installed IANA timezones and explicit locale-tool installation, and verifies applied settings. Improves first-install credential layout and verifies BBR settings before reporting success.

Upgrade notes: host-maintenance writes are now terminal-only. Use `o dns` and `o swap` over SSH; unsupported externally managed configurations report their owner and remain protected. Existing account-security and MFA backup requirements still apply. The short installation entry is deployed only after the matching signed GitHub Release is available.

## v1.18.0 — 2026-10-08

- Adds an account security workspace with opt-in TOTP two-factor authentication, encrypted enrollment secrets, single-use recovery codes, password rechecks for sensitive account changes, replay protection and bounded verification attempts. Existing accounts retain password login until enrollment is completed.
- Adds active-session metadata and revocation, independent display identifiers, copied session state and renewed authorization checks for queued sensitive requests. MFA changes revoke other sessions; panel credential changes revoke all sessions. Invalid-session HTML redirects now abort protected handlers.
- Persists account security events for up to 90 days and 10,000 records. New sign-in environments, recovery-code use, MFA disablement and credential changes can notify configured SMTP / Webhook channels, with deduplication, rate limits, a bounded queue and network deadlines. Initial sign-in also counts as a new environment; IP/browser metadata is not a verified device identity.
- Rebuilds the interface around a light workspace and dark blue navigation, a grouped dashboard metric strip, theme-aware charts, responsive site tables, clearer login and account-security flows, and accessible confirmation dialogs. Preserves existing operations and both interface languages.
- Prevents stale requests and incomplete configuration reads from replacing newer page state or enabling unsafe saves. Remote backup, notification and database backup policy forms stay read-only after a failed load; backend configuration reads reject database errors instead of returning partial defaults. Rule changes save serially using the latest snapshot, and cron submission guards prevent duplicate requests. Keeps valid sessions active after failed MFA step-up checks, preserves unsaved input and distinguishes a submitted maintenance task from a completed one.
- Creates and verifies a private database snapshot before importing a site backup. Failed imports attempt rollback, retain the safety copy if rollback fails, release transferred site locks and clean up owned upload files. Site deletion now retains its deleting record and reports incomplete external cleanup for a later retry.
- Preserves existing destination files when a cross-site copy fails. Panel SQLite recovery stops subsequent restore actions if stopping the service or cleaning up inactive WAL/SHM sidecars fails, preventing recovery from continuing with unsafe database state.
- Blocks fresh installation or reinstallation over retained websites, applies the version guard to every repair/update entry, preserves repositories and signing keys for retained runtime packages, and reuses protected MariaDB client credentials during complete-uninstall checks and cleanup.
- Documents WAL-safe manual database recovery and the separate MFA encryption-key backup. Private installer repair snapshots preserve `account-mfa.key`; ordinary downloadable panel database backups continue to exclude it. SMTP now reports rejection of the final message data as a delivery failure, and Webhook connections retain checked dual-stack fallback.

Upgrade notes: back up the panel database and configuration before upgrading. After enabling MFA, preserve the matching `account-mfa.key` separately and do not roll back to a pre-v1.18.0 binary, which does not enforce MFA. See [upgrade compatibility](docs/upgrade-compatibility.md) and [account security](docs/account-security.md). Publishing the GitHub Release does not by itself deploy the short installation endpoint.

## v1.17.2 — 2026-10-05

- Uses Y/y confirmation after displaying the ordinary or complete uninstall scope; Enter cancels. Keeps inventory ownership checks and the separate backup-deletion confirmation.
- Exits the active terminal menu when its own o/O command file has been removed, preserves uninstall failure exit codes, and explains the expected absence of commands after reconnecting.
- Reports uninstall failure stages and preserves APT/dpkg diagnostics. A failed reload of unrelated sysctl settings no longer interrupts subsequent cleanup; package removal failures still stop the operation.
- Refuses ordinary-uninstall file deletion while the panel service is still active, and documents read-only checks for remaining services, files and packages.
- Ignores generated release assets so both architecture builds retain clean source revision metadata.

## v1.17.1 — 2026-10-03

- Shares APT update inventory parsing between the update page, alerts and completion checks, with a fixed command locale. Reuses tool version detection, rejects malformed address-priority ownership blocks, and avoids duplicate PHP runtime refreshes.

- Organizes the command entry under cmd/ols-wpanel/, backend packages under internal/, templates and embedded assets under web/, and development utilities under deploy/tools/. Updates import paths, resource embedding, repository checks and release builds while preserving installation entry points, published asset names and server paths.
- Runs frontend behavior regression checks in both CI architectures and before release signing, without downloading frontend dependencies or regenerating reviewed browser assets.

- Makes terminal homepage labels consistent, distinguishes service-read errors from stopped services, wraps long login addresses, and reports remaining system packages instead of an unqualified success in terminal update records.
- Adapts sidebar spacing to viewport height, keeps language controls on one line, and preserves independent navigation scrolling on shorter screens without requiring browser zoom changes.
- Clarifies the firewall draft, preview, temporary application and verified-save steps; validates custom port additions and protects unsaved drafts from accidental refresh. Keeps WordPress task controls in site settings and removes duplicate panel tasks from the read-only system list.
- Shows IPv4/IPv6 configuration ownership and existing address-selection rules before applying changes; external rules remain protected and unavailable actions are disabled.
- Removes persistent suggested-value labels and loads configuration suggestions only on request without replacing edited values. Moves optional development tools into the runtime page and distinguishes missing tools from failed or incomplete detection.
- Allows system package upgrades to install required new dependencies, including new kernel packages, while refusing package removals. Rechecks pending updates after completion and keeps an explicit warning with package names instead of reporting an unqualified success when updates remain.

## v1.17.0 — 2026-10-03

- Adds staged SSH port migration for standard systemd SSH services, with inherited firewall sources, Fail2ban updates, verification from the new SSH session, and a five-minute rollback timer. Unsupported socket activation and custom configurations remain read-only.
- Consolidates frontend sources and templates under static/, source-contract tests under tests/repository/, and license notices under third_party/. Keeps README evergreen and links release details through Releases.

- Adds a previewable port access policy with IPv4/IPv6 source scopes, an independent nftables restriction, manual confirmation, timed rollback, and boot persistence. Default drafts expose HTTP, HTTPS, SSH and the panel; HTTP/3 and WebAdmin stay closed and database/cache access stays local. Existing policies are preserved.

- Simplifies the dashboard, groups WordPress fleet maintenance under Websites, and moves ports and firewall settings into Security settings while preserving existing links.
- Displays resource-based configuration suggestions separately from editable current values; refreshing suggestions never replaces unsaved input. Replaces isolated help icons with inline descriptions and aligns firewall controls.
- Adds per-site WordPress scheduled-task controls and restores the panel-managed WP-Cron override when all tasks are disabled; existing jobs and records are retained.
- Adds independent certificate renewal preferences and attempt records for auto-issued certificates, preserves existing defaults, and leaves uploaded certificates under manual management.

- Creates ACME challenge directories before configuring the default OpenLiteSpeed host and repairs missing directories on existing installations, including when the context already exists; rejects unsafe paths without relaxing configuration-directory permissions.
- Removes workload optimization claims from queue presets, preserves live values by default, and previews each current-to-target change before confirmation.
- Separates update preflight failures from package installation, displays complete errors across the page width, and improves section spacing and home-screen balance.

## v1.16.1 — 2026-10-03

- Groups terminal status output with aligned, width-aware fields; separates current DNS from candidate presets and historical update errors from live service status.
- Preserves DNS resolver order and reports the actual read source, including non-resolved environments.
- Separates advanced queue settings from resource status and disables restore without a valid baseline.
- Adds concise queue profiles identified from live values, with parameter details and a separate pre-change confirmation; keeps existing values unless explicitly changed.
- Accepts case-insensitive y/yes for ordinary confirmations while retaining exact destructive confirmations.

## v1.16.0 — 2026-10-02

- Replaces repeated-install prompts with version-aware maintenance navigation, nests destructive actions, requires confirmation before reinstall and prevents Enter from triggering residual-install repair.

- Makes performance status read-only by default, including sampled CPU usage; moves explicitly confirmed queue changes into advanced settings and removes misleading optimization profile labels.

- Rebuilds SSH navigation with eight compact home entries, dedicated status pages, consistent back actions, terminal redraws and pauses after results; retains existing shortcuts.
- Shows dual-stack DNS presets, resolver ownership and probe results; disables unsupported DNS mutations and permits verified IPv6-only resolvers.
- Adds network connectivity checks, time synchronization and timezone pages; displays package update tasks and measured cleanup results.
- Unifies queue ownership: fresh installs retain system defaults; explicit presets migrate legacy installer queue entries, verify live values and persist restored values across reboot.
- Removes duplicate diagnostics/detail menu entries, clarifies cached package-index refresh, and separates current SSH locale from the system default.

## v1.15.1 — 2026-10-02

- Simplifies installation completion and the o/O home screen into a compact Chinese summary and vertically grouped VPS/panel menus; moves details and complete uninstall into explicit help/advanced entries.
- Labels interface addresses accurately and brackets IPv6 addresses in panel URLs.

## v1.15.0 — 2026-10-02

- Adds a compact VPS maintenance menu to o/O while retaining panel information and existing shortcuts; keeps domain login as the main entry and IP as fallback.
- Adds VPS information, system-update status, bounded cache/journal cleanup, managed DNS, reversible IP preference and connection queue presets, and server locale selection.
- Refreshes the VPS layout with overview/maintenance tabs, resource meters, compact help and advanced lifecycle commands; adds a dashboard introduction and explicit update checks.
- Adds explicit complete-uninstall dispatch, website/database inventory checks, website database deletion, and separate backup retention choice. Redis, Fail2ban and unrelated dependencies are preserved.

- Keeps manual update-check failures visible instead of reporting that the panel is current.
- Saves PHP performance changes in one validated batch, with one reload and restoration on failure.
- Stops generating forced LiteSpeed object-cache constants; adds an explicit migration preserving existing effective values in LiteSpeed Cache settings.
- Adds configurable panel domains, staged trusted-certificate installation, hot certificate replacement and automatic renewal. HTTP-01 requires a reachable dedicated domain on port 80.
- Adds compact help disclosures, visible stale-data warnings and timer cleanup; moves WordPress memory editing to software performance configuration.

- Restores missing native OpenLiteSpeed service registration on panel startup and after system package updates, migrates generated Debian SysV service ownership, preserves custom/stopped native services, and rolls back failed recovery.
- Validates OpenLiteSpeed configuration before PHP baseline restarts and reports restart errors instead of silently ignoring them.

## v1.14.0 — 2026-10-02

- Retires the standalone OLS WPanel Optimizer: stops automatic upgrades and installation, moves anomaly sampling into the isolated panel CLI runner, and adds an explicit migration/deactivation/archive action that preserves LiteSpeed Cache and other plugins.
- Manages application-password and update-check policies through a small wp-config.php hook block with no panel API calls or plugin background jobs. Existing password-reset MU rules remain panel-managed; locked sites must unlock before migration and re-lock afterwards.

- Keeps the panel in dark mode and removes the appearance switch and light styles.
- Enables persistent nftables rules on fresh installations without mistaking managed Fail2ban ban chains for an existing firewall policy; boot activation saves the current rules without reloading them.
- Installs a missing time-sync service, preserves existing providers, and distinguishes enabled NTP from confirmed synchronization.
- Reads the actual WordPress table prefix from wp-config.php for domain operations, prefers the MariaDB client, and reports database errors inline.
- Adds a WordPress admin link with support for installation subdirectories and explains the panel-managed replacement for the companion plugin.

## v1.13.1 — 2026-10-01

- Fixes fresh Debian installs where OpenLiteSpeed's package registers only a SysV `lsws` service: installs the package-provided native `lshttpd` unit and a compatible `lsws` alias before applying process supervision. Preserves existing native units and repair mode, and rejects conflicting custom services.

## v1.13.0 — 2026-10-01

- Turns Website Details navigation into real Overview, Cache, Security, and Logs workspaces so only the selected section is rendered and long logs no longer stretch unrelated settings.
- Adds stable hash deep links, including direct navigation to Security & Maintenance from other panel pages, while preserving legacy Website Details anchors.
- Replaces the misleading alias policy shown on sites without aliases with an explicit “not configured” state and adds a one-click shortcut for adding `www` with a path-preserving 301 redirect.
- Corrects file-protection status semantics: protected WordPress sites are green, unprotected sites are warnings, and generic PHP sites are marked not applicable.
- Adds File Manager protection guidance and “Manage Protection” actions both in the directory list and inside a selected WordPress root, opening the exact protection workspace without silently changing permissions.
- Refines protection action hierarchy, keeps scope preview mandatory before enabling, and expands bilingual regression coverage for the new navigation and safety states.

## v1.12.0 — 2026-10-01

- Adds an explicit one-click `www` canonical-domain workflow when creating a site and when editing an existing site, defaulting to a path- and query-preserving 301 redirect to the primary domain.
- Keeps additional-domain handling visible even before aliases are entered, distinguishes examples from saved values, previews redirect behavior, and automatically selects certificate reissue when a panel-managed certificate must cover the new alias.
- Reorganizes Website Details into overview, runtime, cache, protection, and log sections with compact status badges, balanced cards, collapsible technical information, and on-demand log loading.
- Clarifies that the official WordPress LiteSpeed Cache plugin owns WordPress cache policy, while OLS WPanel provides installation, status, recommended setup, purge actions, advanced OpenLiteSpeed synchronization, and the separate Redis object-cache layer.
- Expands bilingual UI and regression coverage for canonical-domain controls, page navigation, cache ownership guidance, and the compact log workspace.

## v1.11.0 — 2026-10-01

- Reworks Ports & Firewall around explicit access scope, permanent or temporary rules, common service presets, compact empty states, creation and expiry times, and nftables packet-hit counters.
- Separates local-only and network-bound listeners, explains host-firewall versus cloud-security-group reachability, and flags network-bound MariaDB or Redis listeners without claiming every listening socket is publicly reachable.
- Adds a guarded protected mode that preflights SSH and panel listeners, restricts both management ports to the current direct administrator IP, switches the input policy from `accept` to `drop`, and automatically rolls back unless the browser confirms connectivity within 90 seconds.
- Makes fresh installs create and validate a persistent nftables `drop` baseline only on an otherwise unmanaged host, preserving repair mode, active UFW, and existing nftables policy ownership.
- Keeps SSH, HTTP, HTTPS, HTTP/3, and OLS WPanel reachable in the fresh baseline while leaving OpenLiteSpeed WebAdmin, MariaDB, and Redis closed by default.
- Sends dashboard and VPS update badges directly to Panel Settings → Panel & System Updates and localizes the new firewall protection operation records.
- Expands installer, router, translation, validation, and secure-default regression coverage for the new behavior.

## v1.10.0 — 2026-09-30

- Reorganizes Security Settings into runtime status, protection, trust-boundary, and privacy workspaces so effective service state is visible without one long page.
- Splits website and SSH allowlists. Official crawler ranges, CDN origins, and website exceptions no longer bypass the SSH Fail2ban jail; existing custom entries remain web-only after upgrade.
- Adds live Fail2ban, nftables, whitelist-timer, active-ban, and CDN trust-boundary status through a read-only diagnostics endpoint.
- Removes the unsafe CDN “compatible mode” guidance. Custom CDN real-IP groups now require trusted vendor origin IP/CIDR ranges before they can be enabled, while Cloudflare continues using system-maintained official ranges.
- Propagates whitelist timer deployment failures instead of silently reporting a saved configuration, adds database migration safeguards, and expands security regression coverage.
- Rebuilds the bundled stylesheet so the Security and VPS workspaces use their intended responsive multi-column layouts instead of falling back to a single column.

## v1.9.1 — 2026-09-30

- Stops a completed system-update result from reappearing as a large success banner every time Panel Settings opens.
- Shows persisted successful updates as a compact timestamped history line, while a newly completed update remains visible for 10 seconds before collapsing automatically.
- Adds an explicit dismiss control for terminal update results and keeps failed updates prominent until the administrator dismisses them.
- Adds JavaScript behavior coverage for restored success, fresh completion, automatic collapse, and persistent failure states.

## v1.9.0 — 2026-09-30

- Reorganizes Panel Settings into focused General, Updates, WordPress Package, Panel Backups, and Operation Logs sections so the page no longer grows into one long workspace.
- Keeps large system-update package lists collapsed by default, moves the GitHub proxy into advanced download settings, and clarifies current-version and last-automatic-update states.
- Separates BasicAuth and Web-login saves; username or password changes now require the current password and commit atomically before active sessions are revoked.
- Adds searchable, status-filtered, paginated operation logs with localized operation names and visible result messages.
- Clarifies that the local WordPress package is only for future site creation and that panel database backups exclude website files, site databases, certificates, and system configuration.
- Adds regression coverage for account mutation safety, log filtering, query validation, and Linux handler compilation.

## v1.8.0 — 2026-09-30

- Adds two bounded DNS presets to VPS Management: Cloudflare for international routing and Alibaba Public DNS for mainland China, each with paired IPv4 and IPv6 resolvers.
- Detects the active resolver and IPv6 default route, tests presets before applying them, verifies resolution afterward, and automatically restores the previous panel-managed configuration if validation fails.
- Keeps DNS read-only when another network manager or an administrator-owned drop-in is detected, and provides an explicit return to system- or cloud-managed DNS.
- Makes `vm.swappiness` recommendations workload-aware: a healthy single WordPress site may use 10, multiple sites or memory pressure keep the kernel default of 60, and zram uses 100.
- Changes fresh-install and upgrade-created Swap defaults to swappiness 60; the panel only applies a different recommendation after an administrator confirms it.
- Detects active-but-disabled nftables persistence and offers a guarded boot-enable action that validates `/etc/nftables.conf` without reloading current firewall rules.
- Improves VPS Management layout, localized status explanations, action feedback, and regression coverage for the new DNS, Swap, and firewall behavior.

## v1.7.1 — 2026-09-30

- Fixes panel login failures caused by a missing or stale CSRF cookie after browser page restoration, cache reuse, or a panel upgrade.
- Refreshes the login CSRF token immediately before authentication and retries one rejected pre-handler request once without weakening CSRF validation.
- Prevents the login page and token endpoint from being cached while keeping both routes behind the panel's random path and BasicAuth layer.

## v1.7.0 — 2026-09-30

- Adds explicit additional-domain policies: new sites default to a canonical 301 redirect, while 302 and same-site serving remain available and existing sites retain their prior behavior.
- Generates host-specific OpenLiteSpeed redirects without reflecting an untrusted Host header, preserves request paths and query strings, and folds HTTP-to-HTTPS canonicalization into a single hop.
- Adds redirect preview and DNS checks to domain management, automatically reissues panel-managed certificates for the primary domain and all aliases, and clearly identifies manual-certificate follow-up work.
- Adds adaptive Swap recommendations to VPS Management: systems with up to 1GB RAM receive a 2GB recommendation, while larger VPSes default to a conservative 1GB emergency buffer.
- Detects active zram, swap partitions, and swap files separately; existing system-managed sources count toward the recommendation and are never modified or deleted by the panel.
- Adds safe controls for applying the recommendation, selecting a 512MB–8GB panel-managed `/swapfile`, and changing `vm.swappiness` without accepting arbitrary shell input.
- Checks free memory before shrinking or removal, preserves at least 8GB of disk headroom, caps projected disk usage at 85%, serializes changes, and requires the exact `REMOVE SWAP` confirmation phrase for deletion.
- Updates fresh installs and the existing best-effort migration to choose the recommended Swap size instead of always creating 2GB or skipping hosts with more than 8GB RAM.
- Prevents destructive uninstall from deleting a user-owned `/swapfile`; cleanup now requires the exact OLS WPanel marker and fstab entry.

## v1.6.0 — 2026-09-30

- Adds a focused VPS Management page with host identity, operating system, kernel, CPU, resource, DNS, NTP, BBR/qdisc, reboot-required, and core systemd service visibility.
- Groups system updates, managed ports, software health, backups, and log analysis into safe operational entry points without exposing arbitrary root shell execution in the browser.
- Adds `o update` for signed in-place update/repair and `o uninstall` for an ordinary panel uninstall that requires the exact `UNINSTALL` confirmation phrase.
- Keeps website files, logs, certificates, OpenLiteSpeed site configuration, MariaDB databases, and shared software during ordinary uninstall; destructive purge remains intentionally outside the web UI.
- Adds deep links from VPS Management to the managed firewall Ports tab and improves the responsive system-page layout.
- Allows a protected manual release run to create a missing SemVer tag only at the exact current `main` commit, while keeping signing and publication in the existing restricted jobs.

## v1.5.0 — 2026-09-30

- Reworks the website performance card around the real cache architecture: the official LiteSpeed Cache plugin manages WordPress integration, OpenLiteSpeed provides page cache, and Redis provides a separate object-cache layer.
- Adds one-click recommended cache configuration for existing WordPress sites, including verified plugin installation, activation, page cache, and isolated per-site Redis settings without requiring another Redis cache plugin.
- Shows the effective plugin, page-cache, and Redis configuration states and links directly to the LiteSpeed Cache settings in WordPress admin.
- Separates page-cache and Redis object-cache clearing so operators can invalidate the intended layer without flushing unrelated data.
- Preserves existing plugin installations, rejects non-regular plugin entry files, and rolls back WordPress configuration when the server-side cache update fails.

## v1.4.1 — 2026-09-29

- Fixes the Settings system-update list so large package sets stay inside a bounded scrolling region in the released UI instead of stretching the page.
- Adds All, Security, and Regular package filters with live counts, plus an explicit show/hide control for the package list.
- Keeps refresh/update actions and task results outside the scrolling region and lets the account and server-settings cards size independently.
- Adds a regression test that rejects the previously uncompiled `max-h-80` dependency and verifies the compact layout contract.

## v1.4.0 — 2026-09-29

- Adds a Ports & Firewall workspace with listener inventory, SSH/panel port discovery, host-policy visibility, and persistent or time-limited nftables allow rules.
- Restricts OpenLiteSpeed WebAdmin port 7080 to an explicit management IP/CIDR and only creates or removes rules owned by OLS WPanel; active UFW and firewalld installations remain read-only to avoid conflicting managers.
- Validates nftables changes before applying them, reconciles managed rules after restart, records changes in the operation log, and retains expired rules when kernel removal fails so access is never silently left unmanaged.
- Adds alert-channel and rule summaries, searchable alert history, more useful empty states for AI Diagnostics and Log Analysis, and a compact troubleshooting/help area with privacy reminders.
- Prepares a compact system-update package list; v1.4.1 completes the released scrolling and filtering behavior.

## v1.3.1 — 2026-09-29

- Reorganizes Software Management into focused Runtime, Performance, and Developer Tools sections to reduce page length and visual noise.
- Replaces repeated repository-status sentences with update notices shown only when a signed APT candidate is actually available.
- Distinguishes the panel's primary LSPHP runtime from installed compatibility runtimes and keeps per-site usage visible.
- Removes empty nftables and Fail2ban configuration cards, prevents undefined values from rendering, and lets configuration cards size independently.
- Improves service-status badges and adds confirmation before stopping or restarting managed services.

## v1.3.0 — 2026-09-29

- Adds fresh-install support for Ubuntu 26.04 LTS (Resolute) on amd64 and arm64 alongside Debian 13 and Ubuntu 24.04 LTS.
- Verifies the Resolute repositories for OpenLiteSpeed/LSPHP 8.3–8.5, MariaDB 11.8, and Redis before release instead of reusing packages from an older Ubuntu release.
- Links system-update package details to the Ubuntu 26.04 catalog and extends the signed bootstrap platform gate.
- Adds native-architecture CI and release checks for Ubuntu 26.04 platform detection and required runtime packages.

## v1.2.5 — 2026-09-29

- Fixes fresh installs stopping at OpenLiteSpeed configuration validation because the no-site fallback root was owned by a privileged UID.
- Assigns the fallback virtual host to the standard unprivileged `www-data` identity and verifies that its UID/GID satisfy OpenLiteSpeed's minimums before validation.
- Repairs the fallback-root identity during upgrades and whenever the managed OpenLiteSpeed registry is regenerated.
- Adds installer, runtime, migration, and Linux build regression coverage for the ownership guard.

## v1.2.4 — 2026-09-29

- Fixes OpenLiteSpeed startup timeouts on Ubuntu 24.04 by aligning the panel-owned systemd drop-in with the PID file actually maintained by `lswsctrl`.
- Replaces the deprecated `KillMode=none` behavior with bounded `KillMode=mixed` cleanup while preserving OpenLiteSpeed's graceful stop path.
- Defers the first required OpenLiteSpeed restart until after the fallback virtual host has been written and the complete configuration has passed validation.
- Migrates only recognized OLS WPanel drop-ins and preserves administrator-authored service policies.

## v1.2.3 — 2026-09-29

- Keeps OpenLiteSpeed runnable before the first website exists by installing a static, no-script fallback virtual host and mapping it to the managed HTTP/HTTPS listeners.
- Repairs existing zero-site installations during panel startup and standardizes service control on the canonical `lshttpd` unit.
- Adds pre-update OpenLiteSpeed configuration and service health checks so package updates stop before mutation when the runtime is already unhealthy.
- Replaces unbounded restart loops for managed infrastructure services with a rate-limited `on-failure` policy while preserving user-customized systemd drop-ins.
- Simplifies Software Management: fresh installs use MariaDB 11.8, existing databases receive same-series updates only, and Redis/nftables/Fail2ban follow authenticated APT candidates without hard-coded upstream-version clutter.
- Adds regression coverage for the fallback virtual host, service migration, package-update preflight, installer ordering, and amd64/arm64 release builds.

## v1.2.2 — 2026-09-29

- Fixes fresh Ubuntu/Debian installations aborting after MariaDB repository setup when `apt-cache policy` received SIGPIPE from an early-exiting `awk` under `pipefail`.
- Adds explicit unexpected-failure exit status and installer line diagnostics while keeping sensitive command arguments out of terminal output.

## v1.2.1 — 2026-09-29

- Improves light-mode contrast, constrains ultra-wide layouts, groups sidebar navigation, and keeps language/theme controls visible in a dedicated footer.
- Replaces dense Security, Firewall, and Software help dialogs with concise bilingual guidance and removes remaining user-visible hard-coded Chinese strings.
- Fixes the announcement feed URL so it targets the tracked `docs/announcement.md` document.
- Reduces the Chinese README to installation, support, feature, and documentation entry points; moves operational recovery details into `docs/operations-and-recovery.md`.
- Removes an unreferenced community QR image and renames stale internal identifiers while retaining only the installer compatibility path required to clean older service drop-ins.

## v1.2.0 — 2026-09-28

- Makes fresh installations use the latest release-verified defaults: LSPHP 8.5 and MariaDB 11.8.
- Keeps LSPHP 8.4 and 8.3 available as per-site compatibility runtimes instead of installing every PHP branch by default.
- Preserves the configured primary LSPHP branch on existing servers, including its CLI and managed PHP configuration path.
- Keeps existing MariaDB installations on their current series; normal package updates remain same-series patch and security updates.
- Updates the signed installer entry, documentation, and regression checks for the v1.2.0 release boundary.

## v1.1.0 — 2026-09-28

- Adds independently installable LSPHP 8.3, 8.4, and 8.5 runtimes with per-site selection for new and existing sites.
- Preserves the selected PHP runtime across SSL renewal, OpenLiteSpeed regeneration, WordPress inventory, administrator management, component updates, and site migration health checks.
- Adds fresh-install MariaDB series selection (10.11/11.4/11.8 on Ubuntu 24.04; 11.8 on Debian 13) using the official repository only after its signing-key fingerprint is verified; existing databases are never silently downgraded.
- Installs Redis 8.10.2 or newer from Redis' official signed APT repository on both supported operating systems and architectures.
- Shows APT candidate updates for OpenLiteSpeed, LSPHP, MariaDB, Redis, nftables, and Fail2ban while keeping service updates within authenticated package repositories.
- Shows the current upstream stable references for Redis 8.10.2, nftables 1.1.7, and Fail2ban 1.1.1 without unsafe source-level replacement of distribution firewall packages.
- Matches the official LiteSpeed packaging matrix where LSPHP 8.5 has no separate `lsphp85-opcache` package.
- Strengthens light-theme contrast for muted labels, table content, status values, and inline legacy colors.
- Adds schema, renderer, architecture, installer, and release-pinning regression coverage for the expanded runtime matrix.

## v1.0.2 — 2026-09-28

- Fixes WordPress inventory scans on OpenLiteSpeed hosts by trusting the configured LSPHP CLI directory instead of incorrectly requiring `/usr/bin`.
- Exposes a sanitized, actionable scan failure reason in the fleet overview and adds a per-site rescan action with bounded progress polling.
- Improves light-theme contrast for compiled table/label components, form placeholders, muted text, and version badges.
- Links service update information in Software Management to the existing signed and validated System Updates workflow.

## v1.0.1 — 2026-09-28

- Makes system-package updates wait for APT locks, retry repository downloads, wait for restarted services, and expose sanitized failure details and progress states in the panel.
- Corrects MariaDB and OpenLiteSpeed version parsing and shows available APT candidate updates without presenting unsafe cross-major upgrades as routine actions.
- Shows the effective Gzip, Brotli, HTTP/3/QUIC, and WebAdmin state managed by OLS WPanel.
- Completes light-theme coverage for tables, hover states, status cards, badges, and semantic alert panels.

## v1.0.0 — 2026-09-27

Initial OLS WPanel release.

- Uses OpenLiteSpeed with isolated per-site LSPHP 8.3 external applications.
- Creates OpenLiteSpeed virtual hosts, HTTP/HTTPS listener mappings, rewrite support, certificates, log paths, LSAPI sockets, and rollback-safe configuration updates automatically for every site.
- Removes the legacy web-server execution path, package assumptions, configuration templates, real-IP helpers, cache handlers, and duplicate per-site runtime files; the installer does not remove unrelated services already present on the host.
- Stores the real per-site LSPHP socket and OpenLiteSpeed virtual-host path, with PHP limits and isolation rendered directly into the OLS virtual host.
- Installs and activates the official LiteSpeed Cache plugin for new WordPress sites and preconfigures Redis object caching with a per-site key prefix.
- Uses `litespeed_cache_*` consistently across the database, API, panel UI, diagnostics, migration snapshots, and companion plugin.
- Supports Debian 13 and Ubuntu 24.04 LTS on amd64 and arm64; ARM64 hosts with unsupported 16 KiB page-size kernels fail closed before installation.
- Adds native-architecture CI checks for the panel, installer syntax, supported-platform detection, and availability of all required OpenLiteSpeed/LSPHP packages.
- Provides signed, architecture-qualified release assets and the verified `https://ols.zangyubin.top/install` entry point.
- Uses only `o` and `O` as panel management commands.
- Keeps the previous site-migration protocol disabled and unreachable until an OLS-native implementation has its own security and recovery test suite.
