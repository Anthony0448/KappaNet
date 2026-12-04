# Next data step: richer CICIDS2017 flow metadata

The current feature-only CSV archive cannot supply connection/time-based grouping. Training on those CSVs with a new random flow split would not establish independent evaluation. Existing models, strict-day scores and threshold policies remain unchanged.

## Required manual download

From the official CICIDS2017 dataset page, obtain **GeneratedLabelledFlows.zip** (the richer labeled-flow export), not **MachineLearningCSV.zip** or another copy of our current feature-only archive:

- Dataset description: https://www.unb.ca/cic/datasets/ids-2017.html
- Publisher download route: https://cicresearch.ca/CICDataset/CIC-IDS-2017/

The publisher route displayed registration fields and a server error during the December 2, 2026 inspection. No registration information was invented or submitted. If the publisher is unavailable, report that rather than assuming another feature-only mirror provides the missing metadata. A ZIP's name alone does not prove its contents.

Save the actual downloaded archive to:

```text
/Users/ben/Documents/Projects/repos/KappaNet/data/prep/GeneratedLabelledFlows.zip
```

An existing local directory or individual CSV can also be inspected; no extraction is required for ZIP input. Do not overwrite the original source archive or earlier results. No VM is needed.

## Inspect the actual contents

From the repository with its virtual environment active:

```bash
source .venv/bin/activate
python processing/inspect_cicids_metadata.py \
  --input data/prep/GeneratedLabelledFlows.zip \
  --output data/reports/cicids_richer_metadata_discovery.json
```

The checker requires Timestamp, Source/Destination IP, Source/Destination Port, Protocol and Label columns (recognized aliases are supported). It streams ZIP members without extracting their paths, records source SHA256 and ZIP CRC, validates endpoints/ranges, counts labels and malformed/missing values, and retains a few timestamp samples. It fails explicitly on feature-only schemas.

Discovery deliberately does not guess an ambiguous date format and exits nonzero until timestamps are explicitly validated. Review the JSON timestamp samples against the publisher's July 3–7, 2017 capture schedule. For example, **only if the actual timestamps match this format**, rerun with:

```bash
python processing/inspect_cicids_metadata.py \
  --input data/prep/GeneratedLabelledFlows.zip \
  --timestamp-format '%d/%m/%Y %H:%M:%S' \
  --output data/reports/cicids_richer_metadata_validated.json
```

Use `--encoding` if the original archive specifies another encoding. Output files are never overwritten. Do not force a format to silence errors; timezone, date ordering and actual capture dates still require verification. A metadata-valid result is not proof of independent sessions.

## What follows the audit

Once the real metadata exist, inspect whether each target attack class has multiple usable connection/time groups. Group both directions of a connection together, account for long flows crossing time boundaries, use boundary gaps, and keep identifiers only as grouping/provenance fields. Freeze partitions before fitting and compare source/connection/time overlap and class coverage.

Classes with insufficient independent groups must remain unsupported rather than being randomly split to produce higher scores. More metadata from the same capture do not create independent capture sessions. If genuine capture-independent coverage is unavailable, any within-capture experiment must be labeled as such; a separate dataset remains necessary for external validation.

No new model or improved performance is claimed from this intake check. Further connection/time-grouped preparation depends on inspecting the actual richer files. The separate closed-set feature-group benchmark can proceed with the existing CSVs; its results do not claim session independence. Keep VM work postponed.

## Executed checks

The checker inspected the real existing `network-intrusion-dataset.zip`: all eight CSVs lack source/destination IPs, source port, protocol and timestamp, and were correctly rejected as unsuitable for metadata grouping. Evidence is in `data/reports/cicids_existing_archive_metadata.json`. No richer archive has been downloaded or validated yet.

The full local suite passed **105 tests and 3 subtests** in 4.29 seconds, including four new synthetic metadata-intake tests. Ruff and Git whitespace checks passed. Existing model artifacts and experiment reports were not overwritten; no new performance result or independent split is claimed.
