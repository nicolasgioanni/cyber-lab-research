# Research Lab

The lab is building a security remediation engine for tracing dependency advisories, reviewing proposed changes and verifying repairs against a clean checkout. Its public overview and private dashboard run on Cloudflare. [Engine overview](https://lab.nicolasmgioanni.dev/)

## Dashboard access

Register a passkey, choose a label and keep the request ID. The operator uses the full ID to review each application personally. Approved members can sign in with their existing passkey. While you use a private lab tab, you can refresh or open another tab in the same browser profile. Five minutes of inactivity locks private access across those tabs and requires your passkey again. The session also expires one hour after sign-in. Private requests require a signature from that browser as well as the session cookie. [Request access](https://lab.nicolasmgioanni.dev/signup) · [Sign in](https://lab.nicolasmgioanni.dev/login) · [Account privacy](https://lab.nicolasmgioanni.dev/privacy)

The repository also preserves the fixtures, measurements and replay instructions for the lab’s published research.

## Observations

The first study compares directory and Git-history scans after a synthetic marker was committed and removed. A clean repository provides the control. In two disposable ARM64 Linux VMs, Gitleaks 8.30.1 reported the same counts in all four cases. Each VM measured two independently created two-commit repositories. The marker had been removed from the current working tree in both runs.

| Sample | Scan mode | Run 1 | Run 2 |
| --- | --- | ---: | ---: |
| Removed marker | Current files | 0 | 0 |
| Removed marker | Git history | 1 | 1 |
| Clean control | Current files | 0 | 0 |
| Clean control | Git history | 0 | 0 |

The [first](site/data/worker-1.json) and [second](site/data/worker-2.json) measurements include the rule digest, UTC time and expected count for each case. The experiment code was the version in commit `f3a6f48`. A [GitHub-hosted Linux run](https://github.com/nicolasgioanni/cyber-lab-research/actions/runs/45087512165) independently produced the same four counts.

## Agentic remediation study

The [Agents study](https://lab.nicolasmgioanni.dev/agents) follows one agent from a CVE identifier to a submitted dependency patch. The [trial record](experiment/remediation/trial.json) preserves the task and command outcomes. The [replay protocol](experiment/remediation/protocol.md), [submitted patch](experiment/remediation/candidate.patch), and [before/after measurements](experiment/remediation/replay.json) let a reader verify the repair without running a model.

## Reproduce the history study

Use Python 3.9 or newer, Git, and [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1). The experiment creates disposable repositories under the system temporary directory. It runs without credentials or network access once the scanner is installed.

```sh
python3 experiment/run.py --output .local/findings.json
python3 -m json.tool .local/findings.json
```

The runner checks the scanner version, writes a count for each sample and scan mode, and exits unsuccessfully on a count mismatch or scanner error. Reports containing raw marker text fail validation. The public CI workflow repeats the experiment with a checksum-pinned Linux binary.

## Research site

Open the [Research Lab](https://lab.nicolasmgioanni.dev/) to read the study. The entry document runs a visible, automatic Cloudflare Turnstile check and presents the access notice. Acceptance opens Home, Agents, Validation, and Retrieval in one document. The [Validation study](https://lab.nicolasmgioanni.dev/validation#study) links each measurement to its rule and source. Refreshing a research view or opening it in a new tab starts a new visit.

The [Access Notice](https://lab.nicolasmgioanni.dev/access-notice), [Privacy Policy](https://lab.nicolasmgioanni.dev/privacy), [Cookies & Browser Storage](https://lab.nicolasmgioanni.dev/cookies), [Terms & Conditions](https://lab.nicolasmgioanni.dev/terms), [Security & Responsible Disclosure](https://lab.nicolasmgioanni.dev/security), and [AI Disclosure & Research Integrity](https://lab.nicolasmgioanni.dev/ai-disclosure) are directly readable. The popup and Access Notice share one text source. A successful acceptance records the displayed policy revision under the lab’s seven-day retention policy.

## Build the site

The page uses the original Smart-Porfolio shell, navigation, policy layout, skill dialog, Space Grotesk type, themes and motion. The vendored CSS modules are annotated with their original filenames and distributed under the accompanying MIT license. The build fingerprints the public presentation assets. [Portfolio source](https://github.com/nicolasgioanni/Smart-Porfolio/tree/de48df2f857656d04f217d4f0e87f816cbfeba4a/src)

Build the rendered documents with Python 3.9 or newer, then run the package and admission tests with Node 22.13 or later.

```sh
python3 build.py
python3 edge/package.py
node --test edge/test.mjs
```

To verify the passkey implementation and rebuild its bundled dependencies, run the following commands from the repository root.

```sh
npm --prefix edge/accounts ci --ignore-scripts
npm --prefix edge/accounts test
npm --prefix edge/accounts run build
```
