# Patching a dependency from a CVE

Given CVE-2022-25883 and a small release-eligibility project, a single agent identified the affected direct dependency, upgraded semver from 7.5.1 to 7.5.2, and preserved all six tested behaviors. An independent replay verified the submitted patch against the same advisory snapshot. [Trial record](trial.json) · [Replay measurements](replay.json)

| Independent measurement | Before | After |
| --- | ---: | ---: |
| Installed semver | 7.5.1 | 7.5.2 |
| Target advisory findings, OSV-Scanner 2.7.1 | 1 | 0 |
| Original behavior tests passed | 6 of 6 | 6 of 6 |

On November 23, 2026, the agent ran once with a fresh context in a disposable offline Linux worker, using gpt-6.2-sol at medium reasoning effort. The frozen advisory identified the package and affected ranges. The agent still had to establish whether the fixture used it, select a compatible fix and verify the change. [Advisory used in the trial](advisory.json) · [Original fixture](fixture)

The first file-listing command tried an unavailable utility. The agent switched to Git, inspected the manifest and lockfile, and confirmed the dependency path with npm. It scanned and tested the baseline, changed only the manifest and lockfile, ran a clean install, checked the installed version, rescanned and reran the tests. [Submitted change](candidate.patch) · [Commands and outcomes](trial.json)

The grading criteria preceded the trial. The evaluator tightened the exact-version and unrelated-lockfile checks after submission. A separate worker applied the patch to a clean copy. A GitHub-hosted Linux run subsequently reproduced the recorded measurements. The scan covered one advisory, and the six tests covered release selection and terminal output. Repeating this patch does not estimate the agent’s success rate on other projects. [Method and replay instructions](protocol.md) · [Linux replay](https://github.com/nicolasgioanni/cyber-lab-research/actions/runs/48212672072/job/147992578106)
