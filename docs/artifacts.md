# Historical artifact storage and provenance

The presentation branch includes the [original benign capture archives](../artifacts/generated-traffic/README.md) and [curated results and frozen bundles](../artifacts/evaluations/README.md). The notes below describe the workspace layout used in the earlier repository audit.

The repository includes experiment source, notebooks with outputs cleared, guides, historical reports, and small CSV/JSON result exports. Raw PCAPs, model weights, runtime logs, ZIP packages, and unpacked raw run directories stay local. Their omission is intentional; a fresh clone alone cannot replay the historical PCAP experiments.

No external artifact download location has been established. Existing copies remain at the paths listed below and in [artifact-inventory.json](artifact-inventory.json). Obtain the trusted files from the project owner or collect a new run using the phase guide. A newly collected run is a new experiment and must not be presented as reproduction of the historical metrics.

## Historical local artifacts

Paths are relative to the repository root.

| Experiment | Required local inputs |
|---|---|
| Phase 1 | `KappaNet_PCAP/Colab/run_20261201_183748_b6wcj6_m/captures.zip`, containing raw PCAPs, schedules, and logs. |
| Phase 2 | `KappaNet_Phase2/captures_phase2.zip`. |
| Phase 3 development | `KappaNet_Phase3/captures_phase3.zip`. |
| Phase 3 challenge | `Phase 3 challenge/captures_phase3.zip` and the original `KappaNet_Phase3/KappaNet_phase3_development_results/bundle.joblib`. |

The inventory records size and SHA256 for 120 files inspected before commit preparation. Its `sha256` fields retain the original reviewed hashes. Where notebook sanitization or environment preparation intentionally changes a working copy, `repository_sha256` records the committed-content hash and `local_original_copy` identifies the preserved ignored original. Missing raw artifacts in a fresh clone are expected, not evidence of successful verification.

To check the critical frozen Phase 3 inputs on the **Mac**:

```bash
shasum -a 256 KappaNet_Phase3/captures_phase3.zip
shasum -a 256 'Phase 3 challenge/captures_phase3.zip'
shasum -a 256 KappaNet_Phase3/KappaNet_phase3_development_results/bundle.joblib
```

Expected hashes, in that order:

```text
55417487f8c8747566b010c4d71ae01603b2c4530b10298c40d3588b9b32b693
d17b1401a8fa977ced8340bd19b5d337c09da05ae4464da60f13ed195cdcf0b2
bd75a828f11cbcd422f6126d448322a12db172c4b4e912ff4795ef5e70532d18
```

Treat joblib files as executable serialized objects: use the original trusted project artifacts and the matching scikit-learn environment. A matching hash establishes file identity, not model validity.

## Packaging and preservation

Generate distributable source ZIPs from Git rather than committing duplicate ZIP copies. The root README gives a `git archive` command. Original Phase 2/3 source ZIPs remain local and contain older upload interfaces; they are historical artifacts and were not repacked in place.

Before notebook cleanup, original notebook bytes were copied under `.local-artifacts/repository-preparation/` at their repository-relative paths. Cell sources remain identical; outputs, execution counters, and execution/user metadata are removed from the shared copies. The previous root `pyproject.toml` was preserved there as well. The audit and historical reports retain their original findings.

Git attributes preserve the original CSV bytes, including line endings, so cloned result exports retain their recorded hashes. Repository preparation was checked by installing the frozen environment into a separate exported staged tree, replaying Phases 1–3 using the trusted local artifacts, regenerating the Phase 1 report, and exercising ten CLI help commands. Historical metrics/predictions/windows matched; no VM was accessed and no new scientific capture was collected.

For future runs, use separate immutable run directories with PCAPs, schedules, logs, source/config hashes, software and VM versions, drop statistics, exported features, predictions, and the frozen model contract. Before sharing larger artifacts, establish a release or storage location and record its URI, size, hash, and provenance in a tracked manifest. No automated upload or publication has occurred.
