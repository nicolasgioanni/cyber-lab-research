# Detecting committed secrets after deletion

Gitleaks found a deleted synthetic marker in Git history in both runs. The same rule returned zero findings when it scanned the current files.

Each run used a fresh ARM64 Linux VM and created two disposable Git repositories. The first repository committed an inert marker and then removed it. The clean control followed the same two-commit sequence with ordinary text. Gitleaks 8.30.1 scanned the current files and Git history of each repository with the same lab-authored rule. [Rule](../rule.toml) · [Reproduction source](../run.py)

| Sample | Scan | Expected | Run 1 | Run 2 |
| --- | --- | ---: | ---: | ---: |
| Removed marker | Current files | 0 | 0 | 0 |
| Removed marker | Git history | 1 | 1 | 1 |
| Clean control | Current files | 0 | 0 | 0 |
| Clean control | Git history | 0 | 0 | 0 |

The eight observations cover one synthetic marker and one rule. The records include each run’s UTC timestamp, scanner version, and rule digest. A GitHub-hosted Linux run reproduced the four counts. [First run](worker-1.json) · [Second run](worker-2.json) · [Linux replay](https://github.com/nicolasgioanni/cyber-lab-research/actions/runs/45087512165)

## Reproduce

Use Python 3.9 or newer, Git and Gitleaks 8.30.1. From the repository root, run the commands below. Once the scanner is installed, the experiment uses disposable local repositories and requires no network access or credentials. [Gitleaks release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)

```sh
python3 experiment/run.py --output .local/findings.json
python3 -m json.tool .local/findings.json
```

The runner checks the scanner version, detects count mismatches, and rejects reports containing the raw marker.
