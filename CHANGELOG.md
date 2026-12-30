# Changelog

Notable changes to Permitra. Dates use ISO format (YYYY-MM-DD).

## Unreleased

- **Dependencies: FastAPI 0.170, Starlette 1.11, uvicorn 0.58, SQLAlchemy
  2.1.10, cryptography 51, Vite 8.4.6, @vitejs/plugin-react 6.4.0,
  react-router-dom 7.18.8.** The routine lift that bundles the three open
  Dependabot pull requests (backend group, frontend group, filelock). The
  locks were recompiled with `--upgrade`, so the transitive pins moved as
  well (among them python-multipart 0.0.37, PyYAML 6.0.5, webauthn 3.1.0,
  aerleon 1.19.0). The development tools move too: ruff 0.17.8, coverage
  7.18.1, and filelock 4.7.0, which clears the advisories reported against
  filelock 4.2.12. filelock is a development dependency and is not part of
  the runtime image. No behaviour change expected; both audits are clean.
  Operators have nothing to configure, the next `up --build` installs the
  new versions.

- **The frontend image installs from the lock file.** `frontend/Dockerfile`
  copied only `package.json` and ran `npm install`, which resolved the
  version ranges anew on every build: the image could hold newer packages
  than the ones CI had built, tested and audited from `package-lock.json`.
  It now copies the lock file and runs `npm ci`, so the image holds exactly
  the locked versions and a build fails when `package.json` and the lock
  disagree. Operators have nothing to configure.

- **Dependencies: FastAPI 0.165, SQLAlchemy 2.1.9, Pydantic 2.14.4, Vite 8.3.8,
  @vitejs/plugin-react 6.3.0.** The routine lift that bundles the open
  Dependabot pull requests for the backend and the frontend group. The locks
  were recompiled with `--upgrade`, so the transitive pins moved as well
  (among them python-multipart 0.0.34, PyYAML 6.0.4, cbor2 6.3.0, certifi);
  Starlette stays at 1.10. The development tools move too (ruff 0.17.6,
  coverage 7.17.4). No behaviour change expected; both audits stay clean.
  Operators have nothing to configure, the next `up --build` installs the
  new versions.

- **Read-only role for audits.** A new role `auditor` gives the person
  examining an instance the rules with their history, zones and networks,
  recertification, the reports including the evidence report, and the audit
  log with its chain verification, on a page of its own. It changes nothing:
  every request that is not a read answers 403 for such an account, decided
  in one place for all endpoints, with the account's own sign-in settings as
  the only exception. User administration, API tokens and the NetBox
  configuration stay with the admin, as does anchoring the audit chain. The
  role cannot be combined with another one. Until now the audit log was
  readable by admins only, so an audit needed an admin account or an admin
  at the keyboard. **Operators:** migration `c4a91e7d3f26` adds the value to
  the PostgreSQL role type and runs on start as usual. A downgrade
  deactivates every auditor account and relabels it `architect`, because the
  older version does not know the role; such accounts have to be reviewed by
  hand after a later upgrade. Demo and development instances get an
  additional read-only account at the next start. Audit events hold
  usernames and source IPs: handing out the role decides who reads those.
  Two things changed for the change approver on the way: the rule page no
  longer offers them the export link, which led to a page they cannot
  open, and the reports page no longer shows them the upload form of the
  drift comparison, which the API refused.

- **What changed since the implementation.** For a component in `to change`,
  the rule page and `GET /api/rules/{id}/implementation` name the version
  operations last confirmed as implemented there and the difference to the
  current rule: sources, destinations and services to add and to take off the
  device, and a changed name, action, zone or environment. Until now the
  preview showed only the rule as approved, so a dropped address was simply
  absent and stayed on the device. A renewed approval that changes nothing on
  the device is shown as such; a component without a confirmed version on
  record says so. Permitra still generates no removal statements.

- **Export of the open implementation work.** `impl=pending` on
  `GET /api/export/{fmt}` and `GET /api/export/aerleon/{target}` exports only
  the rules in force that still have to be configured: implementation status
  missing, `open`, `new` or `to change` on the component named with
  `component_id`, otherwise on the components the format is for. Rules that
  are already implemented there are left out, `to remove` is not part of it,
  and an export with nothing open answers 404. The export page has the option
  *Open implementation only*, and the rule list filtered to *To implement*
  links to it. The audit entry names such an export.

- **Python 3.15.** The backend image and both CIs move from `python:3.14-slim`
  to `python:3.15-slim`; the locks were recompiled inside the new image
  without any version change (every compiled dependency already ships a
  3.15 wheel: pydantic-core, cbor2, httptools, uvloop, psycopg2-binary,
  cryptography). **Operators:** nothing to configure; the next
  `docker compose up -d --build` rebuilds the image on the new base. A local
  virtualenv on an older interpreter keeps working, but 3.15 is what is
  shipped and tested.

- **Frameworks: FastAPI 0.162, Starlette 1.10, SQLAlchemy 2.1.6, Pydantic 2.14.2,
  Alembic 1.20.1, uvicorn 0.54.** Every backend dependency was lifted with
  `scripts/lock_requirements.sh --upgrade` (also aerleon 1.18, webauthn 3.0.1,
  python-multipart 0.0.33, cryptography 50.0.2; development lock pytest 9.2,
  ruff 0.17.3, httpx2 2.16, filelock 4.2.7). The test suite, the PostgreSQL
  migration round trip and the image build pass unchanged.
  **Operators:** SQLAlchemy 2.1 resolves a bare `postgresql://` URL to
  psycopg 3, which the image does not ship. The application now pins such a
  `DATABASE_URL` to `postgresql+psycopg2://` itself, so existing
  configurations keep working; nothing to change. SQLAlchemy 2.1 also no
  longer pulls in greenlet, which the synchronous engine never used.

- **Dependencies: React 19.3.1, react-router-dom 7.18.5, @vitejs/plugin-react
  6.2.1, Mako 1.4.3.** The routine lift that bundles the open Dependabot pull
  requests for the React group, the frontend group and Mako; all within the
  ranges already declared, no behaviour change expected. Both audits stay
  clean. The framework upgrade (FastAPI 0.162, SQLAlchemy 2.1) is deliberately
  not part of this and follows separately.

- **Dependencies: pyasn1 0.6.5, Vite 8.3.5.** pyasn1 0.6.4 carried four
  published CVEs (fixed in 0.6.5); Vite 8.2.x and its `launch-editor` had a
  high-severity advisory that concerns the development server only, not the
  built frontend. In the development lock, urllib3 2.8.0, filelock 4.2.6,
  certifi 2026.10.23 and msgpack 1.2.4 close advisories of their own. Both
  audits are clean again. Nothing else moves: the locks were recompiled for
  those packages only, Vite within its existing range.

- **Development: `scripts/secret_scan.py`** also refuses internal names (host names, addresses,
  user names) read from the gitignored `.secret_scan_internal` or the CI
  variable `SECRET_SCAN_INTERNAL_TERMS`, knows more token shapes, hides the
  matched term under CI, and `--history [--ref <rev>]` walks every blob and
  commit message before a repository or a branch goes public. Operators who
  run the scan in their own pipeline can set the variable; without a list that
  half of the check is off.

- **Workloads, labels and groups: a rule can refer to "the web tier".** A
  workload inventory (hosts, VMs, containers, services with addresses and
  labels; manual or imported from NetBox devices and VMs) and groups built on
  it - by selector (`app=shop, tier=web`) or by list. A rule names a group in
  its source or destination; the group is expanded to its members when the
  rule is written, every member entry carries the group's name, and when the
  membership moves (a label, an import, a list) the rules follow: re-expanded
  and re-checked like an edit, one inadmissible rule refuses the whole change.
  An inventory change keeps the approval and sets implemented components to
  *to change*; a change to a group's definition withdraws it. New pages
  *Workloads*, a group picker in the rule form, `/api/workloads`,
  `/api/objects/groups`, `POST /api/netbox/import-workloads`. Migration
  `a9c4e71d2b58` (GitLab #35).

- **Segments inside a zone, with a matrix of their own and default-deny.** A
  segment is a group lying entirely inside a zone; the segment matrix says per
  directed pair whether rules are admissible, changed by the same request with
  two approvals as the zone matrix (`segment_policy`, `segment_default` items),
  with the same impact preview and the same reset of affected rules into
  review. A zone with segments starts at *permit* so that adding a segment
  never silently invalidates its rules; the switch to *deny* is a request.
  Under deny an intra-zone rule needs an Allow cell between its segments,
  every address has to belong to a segment, and service `any` between
  segments is a risk finding. Every rule path asks the segment matrix
  (create, edit, restore, approve, re-check after a membership change); the
  form shows the verdict live. Segments dialog per zone on the zones page,
  CSV export of the matrix. Migration `b7d3f09c1e52` (GitLab #36).

- **Demo data**: a workload inventory with labels, selector groups, a rule
  written against groups, and the PROD-APP zone segmented with default-deny.

- **Fixes from the functional review of 2026-10-07.** A zone relation set
  from Allow to Block did not send the relation's rules back into review
  (the decision asked by zone name, rules store the code; the re-check on
  zone deletion had the same flaw). The four-eyes set treated any version
  carrying an approved status as a decision, so a requestor who handed an
  approved rule over could approve its next revision; a cycle now ends only
  on a transition into a decision. The live risk assessment for a draft
  answered 500. A configuration in a format Permitra cannot read reported
  `in_sync: true`; it never does now. Deny and reject rules are not rendered
  as (permitting) ACI contracts. Approving a removal closes an emergency
  window; deactivating a rule in force marks its components *to remove*.
  `auth.totp_enabled/disabled` and `rule.deleted` record the source address
  like every other event. The implementation view treats `active` as in
  force and says so for platforms Permitra generates nothing for.

- **Change-management webhook: every lifecycle step, retries, a signature,
  and a write-back that keeps the approval.** The webhook fired on submit,
  approve, reject and zone decisions only; an emergency declaration, an
  implementation report, a removal proposal and an expiry sent nothing. New
  events: `rule.emergency_declared`, `rule.implementation`,
  `rule.removal_proposed`, `rule.expired`, `rule.emergency_expired`. Delivery
  retries twice (10 s, 60 s) and can be signed (`CHANGE_WEBHOOK_SECRET`,
  `X-Permitra-Signature`). `PATCH /api/rules/{id}/change-id` writes the ticket
  number back as metadata; the documented way, `PUT /api/rules/{id}`, reset an
  approved rule to draft. Payloads name the components' enforcement.

- **Demo data**: a Kubernetes NetworkPolicy component (`K8s-NetPol-FFM`) and
  an intra-zone rule in CICD it enforces (SR00106), showing a
  micro-segmentation platform Permitra exports nothing for.

- **A component says how it enforces: firewall or micro-segmentation.** The
  question an auditor asks — is this relation enforced, and how? — was
  answered with a zone pair and a component name. Every component now carries
  an `enforcement` model (`firewall` at a zone transition, `microsegmentation`
  within a zone), derived from its type for everything that exists, and a
  rule reports the enforcement of its components in the API and as a column
  in the CSV export. A new generic component type **micro-segmentation**
  documents platforms Permitra generates nothing for (NSX, Illumio,
  Kubernetes NetworkPolicy, host-firewall fleets; `platform` names which); it
  carries implementation status and drift upload like any other. The BSI
  firewall requirement, the intra-zone component resolution, zone attachment
  and the zone plan key on the model, not on the vendor. Migration adds two
  columns; nothing to do.

- **SECRET_KEY can be rotated, and an admin can reset a user's 2FA.** Rotating
  the key used to lock every 2FA user out (the seed no longer decrypted, every
  code failed, five codes later the account was locked, with no way back short
  of editing the database) and silently blank the NetBox token. Now: session
  signing, TOTP seeds and the NetBox token each get their own key derived from
  `SECRET_KEY` (HKDF); `SECRET_KEY_PREVIOUS` keeps the old key(s) readable;
  encrypted values are re-encrypted under the current key at startup (or with
  `python -m app.key_rotation`); sessions signed with a previous key keep
  working until they expire. A seed no configured key can read is logged, shown
  in the admin list and refused at login with a message naming the reset,
  without counting towards the lockout. `POST /api/users/{username}/reset-totp`
  (admin, audited) switches a user's second factor off. Values written by
  earlier versions are read and re-encrypted on the first start; **nothing to
  do for the upgrade**. See ADMINISTRATION.md, "Rotating SECRET_KEY".

- **Password hashes state their cost, and passwords have a policy.** Hashes
  are stored as `pbkdf2_sha256$<iterations>$<salt>$<digest>` at 600,000
  iterations (OWASP); existing hashes (200,000, no prefix) keep working and
  are rewritten on the next successful login, so there is no migration and
  nobody is locked out. Expect about 0.4 s of CPU per login on a small VM
  where it was 0.13 s. Wherever a password is set, it must now be 8 to 128
  characters, not among the 10,000 most common (SecLists list bundled, MIT)
  and not contain the username or e-mail local part; before, eight
  characters of anything would do.

- **Fixed: the four-eyes check excluded only the newest writer.** Whoever
  requested or created a rule could not approve it, nor could the writer of
  its newest version - and nobody else was excluded. An architect who edited
  the draft could approve it once somebody else had submitted; the submitter
  could approve once any later version (an implementation status, a
  handover, an address propagation) had replaced them as newest. The
  excluded set is now the current review cycle: creator, requestor, and
  everyone who wrote a version or was requestor since the last decision
  closed the previous cycle. Versions by the expiry job or the import count
  for nobody. Names are compared case-insensitively, as everywhere else now.

- **Fixed: free text reached generated configuration unescaped.** A line
  break in a justification, a name or a change ID ended the comment line it
  sat in (Juniper set file, nft and bash host-firewall scripts, Check Point
  `mgmt_cli` script) and made the rest the next statement; the Check Point
  rule name sat inside double quotes on a shell line, where `$(...)` and
  backticks are live; Aerleon zone headers took the zone name as typed. Every
  comment line now goes through `comment_text()`, the rule name through
  `shell_word()`, Aerleon zones through `sanitize_name()`. One-line rule
  fields refuse control characters on input and are bounded to their column
  widths; justification, description and info keep their line breaks and are
  flattened only in the export. **Re-export after upgrading** if you apply
  exports by hand. See EXPORTS.md, "Free text in generated configuration".

- **Excel import: the requestor is resolved to an account.** The four-eyes
  check keys on the requestor as an account username; the import stored the
  typed name from the sheet, which matched no account, so the exclusion that
  names the person accountable for a rule applied to nothing that came in
  through the import. Typed names are now matched against username, full
  name and e-mail (case-insensitive), unresolved ones are listed at the end
  of the import and can be settled with `--requestor-map`. Approval and
  recertification compare names the same way now (case-insensitive), where
  the approval used to compare exactly. The status mapping of the import
  (*umgesetzt* = approved without review) is documented in ADMINISTRATION.md.
  The import also sets the VRF now (`--vrf`, default: the first one); since
  VRFs were introduced it had failed on the NOT NULL constraint.

- **Fixed: an over-long value silently dropped an audit event on PostgreSQL.**
  The columns for actor, object and source IP are enforced there, the failed
  insert was swallowed (auditing must not take the business operation down),
  and the event was simply gone - no row, no gap in the chain, nothing for the
  SIEM. A login attempt with a username of 65 characters was enough to keep
  that attempt out of the log. Values are now cut to their columns before the
  entry is hashed, `detail` and its values are capped at 4096 characters, and
  a cut entry names the fields under `extra.truncated`. A forwarded address
  from a trusted proxy that is not an IP address is no longer recorded, and a
  NetBox URL is limited to 128 characters.

- **Forgotten-password requests are rate-limited and no longer reactivate
  accounts.** `/api/auth/forgot` sent a mail for every request from anyone,
  which made it a way to flood a mailbox and the operator's relay, and it did
  not look at whether the account was deactivated - `set-password` then
  activated it, so a deactivated user could let themselves back in. Now: at
  most `FORGOT_MAX_REQUESTS` (default 5) per source address and one mail per
  account within `FORGOT_WINDOW_MINUTES` (default 15), the response stays the
  same either way, every request is recorded as `auth.reset_requested` with its
  outcome, a new link replaces the previous unused one, deactivated accounts
  get no link, and only an activation link activates. The shipped nginx applies
  `PERMITRA_LOGIN_RATE` to `/api/auth/forgot` as well. **If you run your own
  reverse proxy, extend its sign-in rate limit to that path.** An admin's
  *send reset* on an inactive account now issues an activation link.

- **Changing an address object no longer rewrites approved rules unreviewed.**
  The new IP was written into every rule carrying the alias with no further
  look: zones stayed as they were, the matrix was not asked, and the approval
  stood - an architect or operations account could point an approved rule at a
  new target without anyone approving it. The new address now faces the same
  checks as an edit of the rule, a rule it would leave inadmissible refuses the
  whole object change naming the rule, and a rule in force goes back to draft
  for a new review.

- **ACI export: rules without an EPG mapping are no longer exported as
  contracts.** A contract no EPG provides or consumes enforces nothing, but it
  carried the SR ID, so the drift comparison read the rule as implemented.
  Such rules are named in the warnings and in the tenant description instead,
  and the drift report shows them as *missing* until their addresses are mapped.

- **`GET /api/rules` takes several statuses** (`status=approved,active`). The
  documented Ansible/Terraform examples polled `approved` alone and lost every
  rule the moment operations marked it implemented, because it had become
  `active`. **Check your automation's query** - the examples now ask for both.

- **Changed: CORS is off unless configured.** `PERMITRA_CORS_ORIGINS` used to
  fall back to three localhost development origins on every installation that
  did not set it. The shipped setup is same-origin and the Vite dev server
  proxies `/api`, so neither needs CORS; the default is now no origin at all.
  **If you serve the UI from a different origin than the API, set
  `PERMITRA_CORS_ORIGINS` explicitly.**

- **The read-only check on API tokens fails closed.** It applied only when a
  request object was present, so a call without one treated the token as
  allowed to write. Over HTTP a request is always present; the check is now
  correct regardless.

- **Dependency audits block on `main`, not on merge requests.** A newly
  published advisory still does not stop a correct change from merging, but the
  default-branch pipeline - the one a deployment looks at - no longer shows
  green while it carries known vulnerabilities. On GitLab the audit jobs are
  retried, so a registry outage is not mistaken for a finding.

- **A message template that does not fit its values returns text.** `_()`
  caught only `KeyError`/`IndexError`; a mismatched format spec or attribute
  raised out of the error path it is called from.

- **Fixed: application logging was disabled at startup.** Alembic's
  `fileConfig()` disabled every `permitra.*` logger when the migrations ran, so
  SIEM delivery, NetBox, mail and audit-write failures were logged nowhere.

- **Fixed: the demo reset left the audit checkpoints behind**, and the next
  verification reported a truncated chain. A second `seed_demo.py --wipe` on
  SQLite also crashed, because the wipe relied on cascades SQLite does not
  enforce; dependent tables are now cleared explicitly.

- **PyJWT 2.15.1** (14 advisories fixed from 2.14.0) and **source-map-js 1.2.2**.

- **The backend's dependencies are locked.** `requirements.txt` listed lower
  bounds (`pydantic>=2.13.4`), and the Dockerfile installs it in a cached
  layer - so the versions that shipped were whatever pip resolved on the day
  somebody last edited that file, and nothing recorded which day that was. The
  running backend held pydantic 2.13.4 three weeks after 2.13.5 was released
  and a week after the image was rebuilt. Worse for a tool that generates
  firewall configuration: `pip-audit` was auditing a resolution made at audit
  time, not the one in the image.
  Direct dependencies now live in `requirements.in`, and
  `scripts/lock_requirements.sh` compiles them to a fully pinned
  `requirements.txt` **with hashes** - resolved inside the same image the
  backend is built from, because markers make resolution interpreter-specific.
  The Dockerfile is unchanged. A new CI job recompiles and refuses a lock that
  has drifted from its `.in` file. Dependabot keeps working and its pull
  requests get more honest: they now show every transitive version that moves.

- **The footer can carry an imprint and a privacy link.** A publicly reachable
  instance needs them — § 5 DDG asks that a visitor who has *not* signed in can
  reach them, so they are served from the public settings endpoint and appear on
  the sign-in page as well as in the footer. They are two URLs the operator
  configures (`PERMITRA_IMPRINT_URL`, `PERMITRA_PRIVACY_URL`) rather than links
  to permitra.de, and deliberately so: the operator of an instance is the one
  the imprint names, and printing our address under somebody else's service
  would be worse than printing none. Unset by default, and then nothing is
  shown — a tool on a company network has no imprint obligation. Only absolute
  `http(s)` URLs are accepted: the value is rendered into an `href` on every
  page, where `javascript:` would be stored XSS arriving by typo.

- **Fixed: the stack did not come back after a reboot.** `docker-compose.yml`
  carried no restart policy, so Docker started nothing on boot: the containers
  stayed down until somebody ran `up` by hand, and nothing anywhere said they
  were gone. A test instance sat dark for three days that way. All three
  services now use `restart: unless-stopped` — back after a reboot, still
  stopped when you stopped it on purpose. Existing deployments pick this up on
  the next `docker compose up -d`; a plain `git pull` does not restart running
  containers, so the policy only applies once they are recreated.

- **The exported help page links to the Impressum and the Datenschutzerklärung.**
  permitra.de gained both, and § 5 DDG wants them reachable from every page, not
  from the front page only. The help page is generated here, so its footer is
  too - `scripts/export_help.py` writes the links, and the website's `build.py`
  rewrites them to `imprint.html` / `privacy.html` for the English page. This
  changes the project website; a self-hosted instance is unaffected, and
  deliberately so: its Impressum is its operator's, not ours.

- **Fixed: conflict detection ignored the zone pair.** It compared addresses,
  and that carried an unstated assumption - a network belongs to exactly one
  zone, so overlapping networks meant the same zone transition. `any` breaks it:
  expanded to 0.0.0.0/0 it overlaps every address in the estate, so a ping
  baseline was reported as a "duplicate" of a baseline between two entirely
  different zones and as "overlapping" every ICMP rule anywhere. Two rules can
  only conflict where both are enforced, so the zone pair is now a precondition
  - directional, like the matrix cell it follows. Rules with no zones at all
  (imported from the Excel matrix) keep being compared on their addresses, which
  is the only evidence they have.

- **Operations may have one broad rule: a ping baseline.** When a system stops
  answering, the first question is not *which port* but *does the network reach
  it at all* - and nothing in a rule catalogue answers it, so the search starts
  at the firewall, the one place that could have answered it already. A rule
  can now declare itself the ping baseline between two zones: any-to-any,
  carrying ICMP echo and nothing else. It turns "the network is broken" into
  "the path is open, the service is down", without a change request to find out.
  The exemption is checked rather than claimed - **internal zones only**, **on a
  relation the matrix already permits** (it rides on one, it never creates one),
  **echo only** and **one direction**. Since `any` has no network to derive a
  zone from, a baseline names its two zones, and its components follow from
  those zones and the topology between them, transit clusters included. The risk
  assessment names it at low severity instead of reporting it as too broad; an
  ordinary any-to-any rule still is.
- **Fixed: an ICMP rule limited to ping exported as every ICMP type.** `port:
  ping` was recorded, and every exporter ignored it - Juniper emitted
  `junos-icmp-all`, Check Point `icmp-proto`, ACI a filter entry without a type,
  the host firewalls a bare `-p icmp`. That documented redirects and timestamps
  the rule never granted. They now emit `junos-ping`, `echo-request`,
  `icmpv4T: echo` and `--icmp-type echo-request`, and the drift comparison reads
  "every ICMP type" on a device as a widening of an approval for echo. The
  Aerleon export additionally generated an unresolvable `port: ping` service
  object; ICMP now travels as an `icmp-type` on the term, where it belongs.

- **The path analysis routes over the topology instead of sorting by tier.**
  The hops used to come from the address mapping, ordered by each component's
  north-south tier - which holds while an estate is one straight stack and can
  never say whether there is a way from here to there at all. The component
  links (OSPF, BGP, transfer networks) were already recorded and nothing read
  them; now they are the graph. Three answers follow that ordering could not
  give: **no route** is a finding rather than an invented sequence, **every
  shortest route** is reported because a rule on one redundant path and not the
  other holds until the failover, and a transit cluster appears on its own
  instead of having to be listed on every address behind it. "Nobody documented
  the links" stays distinct from "there is no way".
- **Fixed:** the ACI fabric is listed on nearly every zone because it segments
  *inside* one. Treated as an attachment point it made both endpoints share it,
  and the analysis reported that VPN reaches the production databases without
  crossing a firewall.
- **The demo shows a path across four firewall clusters** - monitoring in the
  data centre polling a partner-facing gateway, across FFM-DC → FFM → BER →
  Extranet. New zone EXTRANET and cluster FW-Cluster-Extranet (the second filter
  of the BSI P-A-P chain). Every hop is derived from the topology; the seed
  distributes each rule along the route the analysis computes, so it cannot show
  a rule missing on a transit cluster the analysis then reports as uncovered.

- **An account can hold several roles**, and its permission is their union
  (#78). Small teams do not have four people for four roles. Separation of
  duties is untouched, because the four-eyes checks key on the acting *account*
  rather than on a role — and `_decide` now also refuses the rule's
  **requestor**, not just its creator and submitter, which is exactly the hat
  that would otherwise have slipped through on a multi-role account.
- **The admin is installation and administration only.** It no longer reaches
  recertification or the reports, in the navigation *and* in the endpoints, and
  campaigns are started and closed by the change approver alone. Notification
  mails follow: an admin is no longer told about a review it would get a 403 on.
  The frontend's `role === X || role === 'admin'` bypasses went with it — they
  contradicted the backend, which has required the named role since #71.
- **Retiring an application proposes its rules for removal** (#85). The
  application is switched off, the holes it needed stay — one of the most common
  ways a ruleset rots. It proposes rather than decides: each rule goes back into
  review and is decided one at a time, the dry run is the default, and whoever
  starts it becomes the submitter and so cannot approve the removals.
- **An evidence report for audits** (#86): every change in a period, optionally
  by zone or application, with requester, approver, justification and date —
  the document an audit asks for, instead of an API to query one record at a
  time. Matrix changes name both approvers, and the report states whether the
  audit log still covers the window rather than looking complete over a gap.
- **Rules and zones are created where they live**, as overlays, and documenting
  an emergency change is an *option* on the new-rule form rather than a second
  entry point. A new rule is prefilled to expire in a year — recertification
  asks whether a rule is still needed, and an open-ended rule never gets asked.
- **Fixed:** the matrix history showed only the approver who finished a change,
  hiding the first of the two approvals that are the control; the help "?"
  navigated to the help page and left you there; overlays inherited the
  typography of whatever opened them; the derived zone on the rule form wore a
  green *approved* badge instead of its protection level; a zone rejected as a
  duplicate reported the error behind the dialogue where nobody could see it.

- **Drift now checks that a rule matches its approval, not just that it claims
  one.** Coverage proved a device rule carried an approved SR ID; it did not
  prove the rule still permitted only what was approved. A rule widened during
  an incident — one host on port 443 opened to `any` — kept its ID and read
  green. The comparison now parses what each rule permits (Juniper, Check Point)
  and reports the ones **wider than approved**; narrower is fine, since
  operations may implement less. A rule that cannot be resolved to compare is
  reported as unverified, never as a pass. (#48)
- **Demo:** two accounts per role, and rules split across both architects, so
  the four-eyes approval and the requestor handover are demonstrable.
- **Fixed:** proposing or confirming a requestor handover greyed the rule page
  (the endpoints return the rule without its history, which the page needs); it
  reloads the full rule after each step now.
- **A rule's requestor can be handed over.** An architect who changes department
  or company proposes a successor for the rules they requested; the requestor
  changes only once that successor confirms — an accountable person is not
  assigned a rule without their consent. An admin may propose for a requestor
  whose account is already gone (the case the recertification worklist flags),
  but not while they are still active. Incoming handovers surface on the
  successor's dashboard.
- **Fixed:** recertification campaigns keyed the worklist by a rule's owner
  (the Bearbeiter who rolled it out), not its requestor. Recertification asks
  "is this still needed?" — a question for the requester, not the implementer.
- **The audit log has a retention period now.** It held usernames and source
  IPs and grew without bound, which GDPR Art. 5(1)(e) and BSI CON.6 make a
  problem — and the hash chain was the reason it could not be solved, since
  deleting one event breaks verification forever. Expired prefixes are now
  collapsed behind a sealed anchor: the segment is deleted, a seal records the
  boundary hash the survivors link back to, and verification resumes from the
  seal. Default is keep-forever; with a SIEM configured nothing is deleted
  before it has been delivered there. (#34)
- **A fresh instance says what it still needs.** First start used to end at a
  login form; what a working instance needs next was scattered and unspoken,
  and a new operator hit "network not assigned to any zone" before the mental
  model arrived. A checklist on the dashboard and admin page now names the
  essentials in dependency order — language, zones, networks, components,
  matrix, accounts, first rule — each step saying why the next one needs it,
  every step linking to the normal page, nothing blocking anything. It
  disappears once the essentials exist. Fewer than two active change approvers
  is warned about permanently: the matrix workflow silently cannot complete
  without them, and approvers leave after setup too.
- **Fixed:** `PERMITRA_INITIAL_ADMIN_PASSWORD` was documented but never passed
  through docker-compose.yml, so setting it in `.env` silently did nothing.
- **Recertification is a review, not just expiry control.** Campaigns ask the
  actual question rule by rule — still needed, still correct, still owned — with
  a fixed scope, a cut-off, a per-owner worklist and three recorded decisions
  (confirm / rework / retire). The report shows who confirmed what and what is
  outstanding; a decision is refused rather than overwritten; owners matching no
  active user are flagged. "When did somebody last deliberately confirm this
  rule?" is answered on the rule itself (`last_confirmed_at`/`by`).
- **The drift comparison counts what is on the device, not just what it
  recognises.** It only ever looked for SR IDs, which answers "did my rules
  arrive?" and misses the question Permitra exists for. A rule somebody opened by
  hand carries no ID, so it produced nothing to find — not reported as
  unjustified, not reported at all — and the report said `in_sync: true` while it
  sat on the firewall. The report now names the unjustified rules by identifier
  and line, and the dashboard carries one coverage figure for the estate together
  with what it could not measure, because an aggregate improves by looking away.
  A configuration in an unreadable format is reported as unreadable, never as
  clean.
- **An emergency change has a way in.** Approval by somebody else holds until the
  application is down and the only approver is unreachable; then the rule gets
  opened on the firewall and a tool without a fast path does not prevent that, it
  only prevents it from being recorded. `POST /api/rules/emergency` documents it:
  mandatory reason, straight into review, and it deactivates itself if nobody
  approves within the window. Its own audit event, because how often it happens
  is what separates a control from a habit.
- **A rule can be rolled back to an earlier version.** As a new version, so the
  history stays complete. This was already the case and was listed as missing.
- **Log and history entries follow the instance language, including their past.**
  They used to be translated as they were written, which froze each one in
  whichever language was configured that day — an instance switched to German
  kept reading English forever. They are stored as the English template plus
  their values now and rendered when read. The implementation status also stopped
  arriving as a Python dict repr.
- **Fixed:** the Check Point pattern in the coverage scan was written against the
  management API spelling and never tried against what Permitra's own exporter
  writes, so a genuine Check Point script scanned as an unreadable format and the
  component silently had no coverage figure.
- **Fixed:** the Juniper exporter carried the rule ID only in an export comment,
  which never reaches the device — so a real SRX dump showed every policy as
  unjustified. It is written into the policy description now.
- **Fixed:** the demo showed a state the application cannot produce — rules
  implemented on every component while still `approved` rather than `active`,
  making the dashboard contradict itself.

## 0.7.4-alpha — 2026-08-23

First public release. **Alpha**: the feature set is complete enough to work with
end to end, and the security audit's critical and high findings are closed — but
it has not been run in production anywhere, the API may still change without a
deprecation path, and no upgrade is supported except forward through the
migrations. Try it, deploy it in a lab, report what breaks. Do not put your
production communication matrix in it yet.

Known gaps, stated plainly rather than left to be discovered:

- List queries load all rules and paginate in memory; with the risk filter on,
  each rule additionally triggers two zone scans. Fine for thousands of rules,
  not for hundreds of thousands.
- Downloads (CSV/JSON export) bypass the central error handling: with an expired
  session the browser saves the error message as if it were the file.
- The containers run as root and without a read-only root filesystem.
- Single instance only: background jobs (expiry, SIEM delivery, checkpoints) are
  not coordinated across replicas, so `replicas: 1` is deliberate.

### Added
- **Core prototype**: rule management with server-assigned `SR#####` IDs (5 digits, up to 99999 rules), structured addresses (IP/CIDR + optional alias), multiple services per rule, review workflow (draft → in review → approved → active, with rejected/deactivated/deleted as the ways out), version history with snapshots, comments, conflict detection (overlap, duplicate, shadowing).
- **Rollout is a status, not a footnote**: a rule becomes `active` automatically once operations confirms it as *implemented* on every assigned component, and falls back to `approved` when one no longer does — so "approved but never rolled out" is visible instead of indistinguishable from "in service". Both states count as in force for exports, drift, path analysis and expiry.
- **Rules are never deleted**: a rule that is no longer needed takes the status `deleted` and stays visible in the overview with its full history; it stops taking effect (no export, no path analysis, no drift, no recertification) but is never removed.
- **Roles**: architect, operations, change approver (one approval for rule reviews, two different approvers for zone/matrix/network requests, four-eyes principle), admin with a focused administration area.
- **Security zones**: zone catalog with BSI P-A-P classification, BSI documentation per zone (owner, protection level per C/I/A goal with maximum principle), zone communication matrix (allow/block) maintained via batch requests with dual approval, hard-enforced BSI principle that zone transitions require a firewall (ACI is intra-zone only), north-south P-A-P diagram.
- **Least privilege**: configurable default-deny for zone relationships without a matrix entry (admin setting `zone_matrix_default`).
- **Network registry**: every network belongs to exactly one zone; rule zones are derived automatically; network→zone mapping changes go through the dual-approval workflow; NetBox import hook prepared.
- **Components**: security components (Check Point, Juniper SRX, Cisco ACI) with automatic component resolution from source/destination, persistent address mappings, component links with link types, SVG topology, ACI anycast gateways with PBR, implementation status per component ("to change" after re-approval, dashboard tile for operations).
- **Analysis**: combined address search and multi-hop path analysis (ordered hops, PBR hops, per-component rule verdicts).
- **Risk hints**: rules are checked for risky patterns (any-to-any, `any` source, very broad networks, risky services with port ranges expanded, `any` service across zones); severity is raised by the target zone's protection level and by an exposed source zone. The criteria are visible to every role (`GET /api/risk/criteria`, shown in the admin area and behind "By which criteria?" on the rule detail page) and the service list is maintainable by admins, with every change written to the audit log.
- **Exports**: Juniper SRX set commands, Check Point mgmt_cli + Management API JSON, EPG-based aggregated ACI contracts (APIC JSON/YAML, vzAny, PBR service graphs), host firewalls (nftables/firewalld/iptables), CSV/JSON, and Capirca/Aerleon integration (Cisco IOS/ASA, zone-based SRX, Palo Alto, iptables, policy YAML for existing pipelines).
- **Drift comparison** between approved rules and uploaded device configurations via SR IDs.
- **Recertification**: validity monitoring with automatic deactivation and extension without losing approval.
- **Accounts & security**: admin user management with activation links, optional SMTP email delivery (activation/reset mails), forgot-password flow, TOTP two-factor authentication, WebAuthn passkeys.
- **Audit & compliance evidence**: unified audit log (`GET /api/audit-log`) over rule versions, zone/matrix/network requests and an append-only event store for sign-in, administration and data-access events — each with actor and source IP; rules are soft-deleted so deletion never destroys the trail. Events are chained with SHA-256 hashes so tampering, reordering or removal is detectable (`GET /api/audit-log/verify`, "Verify integrity" in the admin area), and are delivered to a SIEM at-least-once via a durable outbox that survives restarts and sink outages (`GET /api/audit-log/siem-status`; syslog UDP/TCP or webhook).
- **Integrations**: optional change-management webhook (ServiceNow-ready), full REST API with OpenAPI docs.
- **UI**: German or English interface, set by the administrator for the whole instance (setting `ui_language`) so every user sees the same wording; server-side messages follow the same setting. Light and dark theme, mobile-optimized layout, dashboard, focused approvals page for change approvers.
- **Infrastructure**: Docker Compose stack, Kubernetes manifests, Alembic migrations (auto-run at startup), deterministic fictional demo dataset, public demo with nightly reset, static project website (permitra.de, bilingual).

### Security

Findings from the internal code audit, closed before this release:

- **Backups are encrypted and the restore path is tested.** The dump holds
  password hashes, TOTP seeds, API token hashes and the whole audit chain, and
  was written as plain SQL — reading the backup directory was as good as reading
  the database. `scripts/backup.sh` now refuses to write an unencrypted dump
  unless `PERMITRA_BACKUP_PLAINTEXT=1` is set deliberately, in which case it says
  so on every run; and it refuses a passphrase stored inside the backup directory
  it protects.
  `scripts/restore.sh` plays one back, refuses to overwrite a populated database
  without `--force`, and re-verifies the audit hash chain afterwards. CI runs the
  whole round trip on every pull request, including a check that the encrypted
  file holds no readable SQL.

- **Audit chain anchored externally**: a hash chain is still intact after its
  newest entries are cut off, so checkpoints record the chain end and are
  delivered to the SIEM. What the chain does *not* protect against — an attacker
  with database write access — is stated in the README rather than glossed over.
- **Deleted rules stopped taking effect**: a soft-deleted rule kept its
  `approved` status and still counted as a permitting match in the path analysis
  and as "missing" in the drift report, which would have undone its rollback.
- **Source IP no longer forgeable**: `X-Forwarded-For` is evaluated only for
  proxies listed in `PERMITRA_TRUSTED_PROXIES`; the default ignores it entirely.
- **TOTP codes are single use** and the seed is encrypted at rest. A code used to
  be valid for the whole ±90 s tolerance window, and the seed sat in the database
  in plaintext — read access was enough to mint valid second factors.
- **Sign-in no longer confirms that an account exists**: the password is always
  verified (against a decoy hash for unknown names, so the timing matches), the
  account lockout is only reported once the password proved correct, and the
  passkey endpoint answers identically for unknown, deactivated and
  passkey-less accounts.
- **SSRF through the NetBox address closed**: the URL is validated on save
  (http/https only, no loopback, link-local or metadata targets), redirects are
  no longer followed (urllib carried the Authorization header along), and the
  paginating `next` field must stay on the configured host.
- **Reverse proxy hardened**: Content-Security-Policy, `nosniff`,
  `X-Frame-Options: DENY`, Referrer-Policy and Permissions-Policy, plus a
  configurable rate limit on the sign-in (`PERMITRA_LOGIN_RATE`). HSTS is
  deliberately left to the TLS-terminating proxy in front.
- **Bounded inputs**: the actual-configuration upload is capped (4 MB in the
  application, 8 MB at the proxy) instead of being unbounded.
- **Background jobs off the event loop**: an unreachable SIEM used to stall the
  whole API; delivery, anchoring and expiry now run in worker threads with a
  backoff.

### License
- Apache License 2.0.
