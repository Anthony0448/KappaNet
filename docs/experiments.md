# Experiments

The root README is the current manual workflow. The optional SSH controller and `scripts/smoke_test.sh` belong to the earlier automated workflow; they are not required and should not be used as the manual smoke test.

For a manual smoke test collect one BENIGN experiment as documented, transfer its three capture artifacts and generator journal, then run `processing/build_dataset.py`. Verify at least one aligned observation. One benign run checks plumbing only: classification requires at least six independent runs per original class, three classes, unique seeds and varied profiles/rates/concurrency. Repeat the smoke test for PortScan and SYN_BURST before collecting research runs.

No live SYN sending or VM capture is part of automated developer tests. Failed, dropped, missing, ambiguous, duplicated or too-short recordings must be investigated or recollected. Root-owned capture helpers must be refreshed with VM2 setup --configure when shared capture code/config changes.
