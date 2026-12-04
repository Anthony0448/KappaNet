# Frozen-model VM evaluation: BENIGN and PortScan

This phase prepares an external test of the two saved CICIDS classifiers using
new benign HTTP and bounded TCP-connect port scans. It covers only two original
categories, not all twelve trained categories. The existing uploaded Phase 4
traffic is benign baseline evidence; repeated timing clusters are not attacks.
No collection, new attack recall, or model accuracy is claimed by adding these tools.

## Prepare and collect

Use the manual host-only VM setup and the [original Java extractor](cicflowmeter.md).
The extraction machine must be Linux x86_64. Set the actual lab addresses in the
same root config on both VMs, then refresh the installed victim capture config
with its setup `--configure`. Uploaded captures used `.64.6` and `.64.8` on
`192.168.64.0/24`; repository defaults use `192.168.56.0/24`. Do not mix configs.
Confirm isolation manually before enabling `isolation_confirmed`.

The fixed [collection schedule](vm_evaluation_schedule.json) contains two pilot
runs, then ten independent final runs per category. Each record gives the exact
ID, globally distinct seed, profile, duration, count, rate ceiling and concurrency.
Alternate benign and scan runs as listed. Scan only `traffic.scan_ports` in the
shared config. This is a small lab TCP-connect scan, not a reproduction of the
full original CICIDS2017 attack environment. Record the Git revision and both
VM environment reports with the collection.

From the repo root, for the first pilot:

```bash
# VM2; start service once, then start capture before each generator run
./vm2-victim/start_services.sh
./vm2-victim/capture.sh start benign pilot_benign

# VM1; wait until capture reports capturing, then generate traffic
.venv/bin/python vm1-generator/traffic_generator.py benign \
  --experiment-id pilot_benign --seed 9001 --profile mixed \
  --duration 30 --max-requests 100 --max-connections 2 --rate 5

# VM2; wait at least 3 seconds after generation, then stop recording
./vm2-victim/capture.sh stop
```

Repeat for `port_scan pilot_port_scan`, seed `9002`, then follow every final
schedule entry. Pause at least five seconds between runs. Benign `periodic` has
steady spacing; `bursty` groups four requests with a four-interval pause after
each group. `mixed` and `paced` retain seeded jitter. The recorded effective rate
is 60–100% of the ceiling. Deadlines may truncate groups or operation counts.

Retain VM1 `data/manifests/<id>.traffic.json` and VM2
`/var/lib/kappanet/captures/<scenario>_<id>.pcap`, `.capture.json`, and `.tcpdump.log`.
Use fresh IDs/seeds for recollection; never rename or reuse an old recording.
Keep the original journals and capture metadata unchanged.

## Pilot and final datasets

Transfer pilot PCAPs into `data/vm_pilot/pcaps/` and their journals, capture JSONs
and logs into `data/vm_pilot/manifests/`. On the Linux extraction machine:

```bash
.venv/bin/python processing/build_vm_flow_dataset.py \
  --config config.yaml --manifests data/vm_pilot/manifests \
  --pcaps data/vm_pilot/pcaps --output data/vm_pilot/flows
.venv/bin/python ml/evaluate_vm.py --data data/vm_pilot/flows \
  --output results/vm_pilot
```

Review raw extraction, quarantine reasons, class/run counts and row provenance.
Verify both categories have accepted flows, plausible durations/counts, and no
capture drops. Resolve pilot problems before freezing code/config. Pilot scores
check plumbing, not final performance. Do not tune the models or thresholds.

Collect the twenty final runs after the pilot. Put only final PCAPs in
`data/vm_final/pcaps/` and only final metadata/journals/logs in
`data/vm_final/manifests/`. Repeat the two commands using `vm_final` paths. Keep
pilots and previously inspected historical captures out of this final dataset.
There is no training split because both models remain frozen.

The builder rejects incomplete runs, unknown/positive drops, changed or reused
captures, reused seeds, inconsistent endpoints and unsupported scenarios. Java
processes entire captures, not ten-second aggregates. Clock offsets map operation
times into capture time; flow timestamps have one-second uncertainty and matched
operations allow a two-second TCP teardown tail. Ambiguous, unmatched, failed or
boundary-crossing flows are quarantined. These time/tuple rules are labeling
assumptions: do not generate unrelated concurrent traffic.

Outputs are `flows.csv` (76 ordered features plus label/run/row metadata),
`manifest.json`, `quarantine.json`, and per-run raw/normalized Java exports and
extraction sidecars. The manifest includes source hashes, extraction settings,
accepted counts and run provenance, including runs with zero accepted rows.
Only the 76 allowlisted numerical columns enter the saved pipelines.

The evaluator requires both BENIGN and PortScan, verifies the data hash, model
tasks and feature order, then scores identical row IDs with both models. It writes
`predictions.csv` and `metrics.json`: per-class precision/recall/F1, false-positive
rates, confusion matrices, errors/counts by run, model/data hashes, and unobserved
training categories. Unexpected predicted categories remain in the matrix;
undefined rates are JSON null. `--binary-model` and `--multiclass-model` can select
trusted alternative bundles, but defaults are the two existing closed-set models.
All output directories refuse overwrite; choose new paths for retries.

## Completion and sharing

Preparation is complete when the tests and pilot plumbing pass. Empirical
completion requires successful real Java extraction and ten accepted independent
final runs per category. Recollect rejected/empty runs with fresh IDs/seeds.
Report the measured values without inventing a performance pass threshold.
Multiple flows from one connection/run are correlated; raw flow counts are not
independent trials. Matching feature names still does not certify numerical
parity with the CICIDS2017 training export.

Package original final PCAPs, journals, capture JSON/logs, config snapshot,
environment reports and the Git revision separately from result exports. Include
a SHA-256 inventory. Generated `data/` and `results/` stay ignored; explicitly
review any curated archive selected for publication. Local tests remain ignored
by repository policy. Never fabricate captures or overwrite the historical pilot.
