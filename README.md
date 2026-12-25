# Research Lab

This repository publishes the lab’s research, measurements, and reproduction instructions. Cloudflare serves the visitor entrance and the private dashboard. [Cyber Lab](https://lab.nicolasmgioanni.dev/)

## Dashboard access

Choose a label, select **Create passkey** and confirm on your device. Wait for **Pending owner review** and save your request ID. If you lost the receipt, use the same passkey on **Sign in** to retrieve a pending request without starting a session. The operator uses the full ID to review each application personally. Each approval allows one to 20 sign-ins within seven days of approval. It may start immediately, on schedule or at first sign-in before a deadline. Only one guest session can be active. Opening Home preserves an active session. Sign out to end it across all its tabs. A new sign-in after sign-out or inactivity counts against the allowance. Once it runs out or access expires, a verified passkey can request a fresh review. While you use a private lab tab, you can refresh or open another tab in the same browser profile. Five minutes of inactivity locks private access across those tabs and requires your passkey again. The session also expires one hour after sign-in. Private requests require a signature from that browser as well as the session cookie. [Request access](https://lab.nicolasmgioanni.dev/signup) · [Sign in](https://lab.nicolasmgioanni.dev/login) · [Account privacy](https://lab.nicolasmgioanni.dev/privacy)

## Published studies

- **Detecting committed secrets after deletion.** In both runs, Gitleaks found the removed synthetic marker in Git history and found nothing in the current files. [Results, run records and reproduction instructions](experiment/history/README.md)
- **Patching a dependency from a CVE.** The agent located the direct dependency, submitted a two-file patch, and passed the original six tests in an independent replay. [Trial narrative, measurements and replay instructions](experiment/remediation/README.md)

## Planned work

Future control evaluations will compare alerts for authorized, simulated activity with ordinary events. Planned retrieval research will use a synthetic corpus to measure permission enforcement, citation accuracy, and handling of untrusted documents. Neither project has published measurements yet.

## Visitor entrance

The automatic Cloudflare check and access notice open a minimal Cyber Lab page with sign-in and access-request links. Direct links to sign-in and signup use the same gate. For five minutes after acceptance, refreshes and additional tabs in the same browser can present a fresh proof without repeating the notice. Signing in carries acceptance until that session ends. A revised notice requires fresh acceptance. [Visitor entrance](https://lab.nicolasmgioanni.dev/)

The [Access Notice](https://lab.nicolasmgioanni.dev/access-notice), [Privacy Policy](https://lab.nicolasmgioanni.dev/privacy), [Cookies & Browser Storage](https://lab.nicolasmgioanni.dev/cookies), [Terms & Conditions](https://lab.nicolasmgioanni.dev/terms), [Security & Responsible Disclosure](https://lab.nicolasmgioanni.dev/security), and [AI Disclosure](https://lab.nicolasmgioanni.dev/ai-disclosure) are directly readable. The popup and Access Notice share one text source. A successful acceptance records the displayed policy revision under the lab’s seven-day retention policy.

## Portfolio health

The owner dashboard shows independent site and mail reports in **Overview**. A failure in one source leaves the other available. The dashboard cannot change DNS.

**Site checks** link to the latest [Portfolio health workflow](https://github.com/nicolasgioanni/Smart-Porfolio/actions/workflows/observability.yml) on GitHub. The edge reads the [public summary step](https://github.com/nicolasgioanni/Smart-Porfolio/blob/main/docs/operations/RUNTIME_POSTURE.md#scheduled-health-checks) for the upstream repository's `main` branch and matching run attempt. It sends no token or browser session data. It never substitutes an earlier successful run. Site results become stale after 36 hours.

The owner monitor shares one refresh across tabs and locations. A single row in the existing private D1 database holds a bounded public run summary and refresh state. It contains no owner information, raw provider responses or mail data. A completed measurement is reused for up to ten minutes. A pending run is checked again after 30 seconds. A refresh that stops unexpectedly releases its place after 12 seconds.

A temporary GitHub failure gets one retry within a six-second budget. On first load, **Retrying…** indicates a follow-up after four seconds. The dashboard then polls every 30 seconds while visible. A hold explains a delayed refresh, provider refusal, quota limit, rejected report or missing run. When GitHub requests a wait, the panel shows the earliest retry time in UTC. The hourly reset applies when the remaining quota reaches zero. If the run list is temporarily unavailable, **Last verified checks** identifies a previous measurement up to 36 hours old. It cannot supply a current verdict. A newer run, incomplete jobs or rejected data suppress that history.

**DMARC reporting** shows a weekly Cloudflare summary for the two complete Monday–Sunday weeks before the reporting Monday. Dates are UTC. The collection time indicates when the source was checked. The report time indicates when the weekly result was compiled. **Hold · insufficient data** means the reports do not yet establish two clean weeks. **Review** requires two clean weeks. It does not authorize a policy change.

The owner monitor reads `GET https://guard.internal/v1/weekly` over the same private binding and authorization checks as the status panel below. The Postmark credential stays with the Cloudflare collector. GitHub supplies no mail results. The lab reads no raw reports and never caches the weekly response. The weekly response contains exactly `version` (1), `at`, `sourceAt`, `periodEnd` (Unix seconds), `policy` (none, quarantine or reject), `status` (insufficient, investigate or review) and `cleanWeeks` (0–2).

The exclusive period end is Monday at 00:00 UTC. The report window opens that Monday at 09:17 New York time and closes the following Monday at 00:00 UTC. Source data must have been collected after the period closed and within 24 hours of the report. The previous report expires when the next window opens or after eight days, whichever comes first. A missing or invalid weekly report shows **Hold · no current report**. Verify with `node --test edge/portfolio-*.test.mjs edge/test.mjs` offline.

### Live mail coverage

**Postmark coverage** shows when tracking began, the last collection, and the number of retained reports. History counts complete weeks since tracking began under the current DNS record. A week can be old enough for review while still lacking complete, clean reports. Flagged authentication results and unclassified reports appear separately. A collection older than 24 hours shows as stale.

**External delivery** tracks the Gmail test and the last gap alert. A collection at least 48 hours after a confirmed Gmail test or contact email delivery can flag a missing report in **Overview** and **Alerts**. Coverage means a report interval includes the delivery time. Aggregate reports cannot identify an individual message. **Other domains** shows reports, messages and failures received for the root, lab and notification domains over the last 14 days. Those counts have no effect on the portfolio sender’s weekly score.

The owner monitor requests `GET https://guard.internal/v1/coverage` over the same private service binding. It accepts only version 1 summaries up to 45 minutes old with bounded counts, timestamps and fixed status labels. Missing data stays unavailable. The dashboard receives no addresses, raw reports or credentials. The response is never cached.

**Daily Gmail tests** shows the last result, next test, oldest outstanding 48-hour deadline and last alert for each of the three other domains. **Submitted** confirms the sending service took the message. **Delivered** requires independent confirmation. **Unconfirmed** calls for review. The matching period must cover the test time for that domain. A new test leaves earlier gaps open. These results are separate from the weekly score.

The production owner view reads a summary through the private `LAB_DAILY_MAIL` binding. It sends no browser data and cannot trigger deliveries. Missing, invalid or stale snapshots appear as unavailable. The alert monitor runs independently of the dashboard.

**Reporting DNS** in the owner view checks the root, lab and notification policies against Cloudflare and Google Public DNS. The server requests only those three fixed TXT names, with no browser headers or credentials. A match requires one record from each resolver with the expected policy and aggregate destination. The result can be reused for one minute. A mismatch, timeout or disagreement does not confirm reporting. DNS confirmation and received report counts are independent, and neither controls portfolio policy changes.

## Private email security guard

The owner Overview has a separate, read-only **Email security** section. An optional `LAB_DMARC_GUARD` service binding supplies a version 1 status from `GET https://guard.internal/v1/status`. The production Pages dashboard calls it only on `lab.nicolasmgioanni.dev`, after the signed session, owner role, and normal device policy checks. The separate isolated owner Worker additionally requires enforced devices. It forwards no browser credentials. The service fetch uses manual redirect handling for Workers compatibility and rejects redirects before reading the response body. Missing, invalid, unreachable, or more than 45-minute-old status is unavailable. Other panels remain independent. Each review checks three types of mail across two weeks. The guard counts confirmed DMARC failures under the current policy from the start of the two-week window through the latest observation.

The guard must return JSON with exactly `version`, `asOf`, `armed`, `policy`, `spf`, `dkim`, `cleanWeeks`, `verifiedPaths`, `failures`, `rollbackReady`, `nextReview`, `state`, and `incidents`. Times are epoch seconds. `nextReview` may be null. Policy is `none`, `quarantine`, `reject`, or `unknown`. SPF and DKIM are `pass`, `fail`, or `unknown`. The three nullable counts allow 0–2 clean weeks, 0–6 verified paths and 0–9999 failures. State is `observing`, `blocked`, `ready`, `promoted`, `rolled_back`, `locked`, or `error`. Incidents are at most five objects with exactly `at` and `kind`, where kind is `auth_loss`, `delivery_failure`, `operator`, or `rollback`. The remaining flags are booleans and `version` is 1.

Before a separately authorized production deployment, establish the `portfolio-dmarc-status` service. Production Pages configuration binds `LAB_DMARC_GUARD` to it and sets `LAB_DMARC_GUARD_ENV` to `production`. Preview has neither. The Pages endpoint is owner-only and accepts the current staged or enforced device policy, exactly like the rest of owner monitoring. The isolated owner Worker requires enforced devices and separate configuration of the same binding and flag. Verify the service contract and unavailable behavior before deployment. No public guard URL or database access is needed. The status Worker is deployed separately.

## Build the site

The page uses the original Smart-Porfolio shell, navigation, policy layout, skill dialog, Space Grotesk type, themes and motion. The vendored CSS modules are annotated with their original filenames and distributed under the accompanying MIT license. The build fingerprints the public presentation assets. [Portfolio source](https://github.com/nicolasgioanni/Smart-Porfolio/tree/de48df2f857656d04f217d4f0e87f816cbfeba4a/src)

Build the portal with Python 3.9 or newer and run its packaged admission and interface checks with Node 22.13 or later. Study files live outside the site directory.

```sh
python3 build.py
python3 edge/package.py
node --test edge/test.mjs edge/*.test.mjs
```

To verify the passkey implementation and rebuild its bundled dependencies, run the following commands from the repository root.

```sh
npm --prefix edge/accounts ci --ignore-scripts
npm --prefix edge/accounts test
npm --prefix edge/accounts run build
```

For a separate local owner build, run `python3 edge/package.py --owner`. This writes a Worker and a directory of presentation assets under `.local/owner/`. The public Pages build uses only `dist/`. Both builds use the same policy text. Building them does not authorize any device or enable a new hostname.
