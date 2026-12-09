# Research Lab

This repository contains the public research site and the self-contained experiments behind its findings. The first study compares Gitleaks directory and Git-history scans of an inert marker that was committed and then removed. A second repository with ordinary text provides the negative control.

## Observations

In two disposable ARM64 Linux VMs, Gitleaks 8.30.1 reported the same counts in all four cases. Each VM measured two independently created two-commit repositories. The marker had been removed from the current working tree in both runs.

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

## Research engine and dashboard

The [engine overview](https://lab.nicolasmgioanni.dev/) introduces the research project. The studies above are available to visitors after the research notice. The private dashboard starts as an empty workspace for accounts the operator approves individually.

To request dashboard access, register a passkey and choose an account label. Keep the full request reference and share it privately with the operator for review. After approval, use the same passkey to sign in. The dashboard runs on Cloudflare and offers no commands, scanner jobs or model calls. Its account and retention practices are described in the [lab privacy policy](https://lab.nicolasmgioanni.dev/privacy).

The page uses the original Smart-Porfolio shell, navigation, policy layout, skill dialog, Space Grotesk type, themes and motion. The vendored CSS modules are annotated with their original filenames and distributed under the accompanying MIT license. The build fingerprints the public presentation assets. [Portfolio source](https://github.com/nicolasgioanni/Smart-Porfolio/tree/de48df2f857656d04f217d4f0e87f816cbfeba4a/src)

Build the rendered documents with Python 3.9 or newer, then run the package and admission tests with Node 22.13 or later.

```sh
python3 build.py
python3 edge/package.py
node --test edge/test.mjs
```
