# Train two models for the VM environment

This workflow collects new lab campaigns, trains supervised binary BENIGN/ATTACK
and multiclass BENIGN/nine-scenario models, and compares them against the original
models. No external datasets are used. Binary classification is supervised, not
an unsupervised anomaly detector. Original models and historical captures remain intact.

## Collect on the existing isolated VM pair

Update both VMs to the same repository revision. Keep the working host-only lab
network and previously installed dependencies. From the repository root, start
VM2 first, then VM1:

```bash
# VM2 (receiver)
bash vm2-victim/run_adaptation.sh
```

```bash
# VM1 (generator)
bash vm1-generator/run_adaptation.sh
```

No addresses or extra flags are required. VM2 may request sudo at startup; a
keepalive refreshes that credential during the batch. Existing isolation checks,
paired targets, ports, capture supervisor, rate ceilings and concurrency caps remain.

The batch runs **12 campaigns, about five hours total**. Each has 22 one-minute
segments, two episodes per category, four benign-only segments, and gaps.
Campaigns 1–6 are training, 7–9 validation, and 10–12 final test. Assignments are
recorded before collection. Random seeds and segment profiles vary protocol mix,
spacing, timing and keepalive counts. Slow scenarios repeat short connections to
increase sample coverage. Attack concurrency stays at two, ordinary starts at
most two per second, and flood requests at most four per second/40 per episode.
These are bounded protocol simulations, not proof of successful exploitation or DoS.

VM2 prints `Transfer this collection: ...zip`. That ZIP is under
`data/adaptation/<batch-id>.zip` and includes the index plus all original capture
ZIPs. Individual recordings remain under `data/mixed/`. Transfer the collection
ZIP to your computer. Interrupted runs retain captures and an incomplete index;
they are not promoted to final data. Automatic resume is not provided. Resolve
any failure before starting a fresh batch.

## Package and run in Colab

On your computer, from the repository root:

```bash
python3 processing/package_vm_adaptation.py --collection /path/to/COLLECTION.zip
```

Open `notebooks/vm_adaptation.ipynb` in Colab, select CPU and **Run all**. Upload
`results/vm_adaptation_input.zip`. Choose a fresh `--output` when packaging again.
Setup downloads dependencies and pinned Java source, not external datasets.
Colab only processes recordings; traffic collection runs on the VMs.

The workflow checks hashes, identities, seeds, reused PCAPs, declared partitions
and the common batch identity. Each campaign is extracted separately with the
same pinned Java revision. Each must have accepted flows for all ten labels.
Each training category needs at least 20 flows; each validation/test category at
least ten. These are readiness checks, not statistical power guarantees. Missing
coverage stops training rather than relabeling or moving flows between partitions.

Both tasks try three fixed RandomForest settings: unlimited depth/leaf size 1,
depth 16/leaf size 2, and depth 24/leaf size 4. Each uses 200 trees, balanced class
weights and seed 42. Imputation and classifiers fit training only. Maximum
validation macro-F1 selects the winner, with the first setting winning ties.
No thresholds are tuned. Both winners are saved before final-test predictions.

## Review results

The downloaded results ZIP contains `adaptation/` with:

- `models/binary/model.joblib` and `models/multiclass/model.joblib`: separate
  candidates using the existing 76-feature prediction contract.
- `selection.json`: validation trials and selected parameters.
- `comparison.json`: baseline/candidate confusion matrices, precision, recall,
  F1, false-positive rates, macro-F1, campaign counts and hashes.
- Partition feature tables and row-aligned validation/final-test predictions.

Raw extraction evidence remains under `datasets/`; calculation checks stay in
`compatibility/`. Plot failures do not block numerical exports. Execution failures
download partial logs. No improvement is assumed.

Compare attack recall and benign false alarms alongside macro-F1. Payload-based
categories can overlap in flow measurements. These are separate campaigns from
the same VM pair, not independent-deployment validation. After inspecting final
test scores, tuning the experiment requires new final-test campaigns. The already
inspected historical campaign is development evidence and is rejected by this protocol.
