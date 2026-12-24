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

The owner dashboard shows site checks and DMARC reporting in **Overview**. Each column links to the workflow run behind its numbers. Site results become stale after 36 hours. Mail results become stale after eight days. A successful mail check can still say **Hold** when the evidence is incomplete. Two clean weeks mean the reports are ready for review. The dashboard cannot change DNS.

The existing owner monitor reads the [Portfolio health workflow](https://github.com/nicolasgioanni/Smart-Porfolio/actions/workflows/observability.yml) through GitHub's public API. It checks the most recent site run and the most recent Monday or manual mail run independently. Only the upstream repository's `main` branch and the matching run attempt qualify. The server reads the [versioned summary steps](https://github.com/nicolasgioanni/Smart-Porfolio/blob/main/docs/operations/RUNTIME_POSTURE.md#scheduled-health-checks) without a token. It sends no browser session data to GitHub and requires no new bindings.

The edge caches validated summaries for up to ten minutes. A temporary GitHub connection failure, timeout or server error gets one retry within a six-second budget. If the latest site and mail checks are in separate runs, a failed jobs lookup leaves the other report visible. The edge never substitutes an earlier successful run. It respects GitHub rate limits and rejects redirects and invalid data without a rapid retry.

On first load, a temporary failure that outlasts the edge retries displays **Retrying…** for the missing report. The dashboard makes one automatic follow-up after four seconds, then resumes its normal 30-second polling while visible. It does not cache these transient misses as empty results. If the panel still shows **Hold**, check the relevant run for its summary step and the edge logs for the lookup stage and failure category. The logs omit provider responses and owner information. **Hold · insufficient data** means Postmark responded but lacks enough clean evidence. Use `node --test edge/portfolio-*.test.mjs` for offline checks.

## Private email security guard

The owner Overview has a separate, read-only **Email security** section. An optional `LAB_DMARC_GUARD` service binding supplies a version 1 status from `GET https://guard.internal/v1/status`. The production Pages dashboard calls it only on `lab.nicolasmgioanni.dev`, after the signed session, owner role, and normal device policy checks. The separate isolated owner Worker additionally requires enforced devices. It forwards no browser credentials. The service fetch uses manual redirect handling for Workers compatibility and rejects redirects before reading the response body. Missing, invalid, unreachable, or more than 45-minute-old status is unavailable. Other panels remain independent. The public portfolio reports above continue to use GitHub. Each review checks three types of mail across two weeks. The guard counts confirmed DMARC failures under the current policy from the start of the two-week window through the latest observation.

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
