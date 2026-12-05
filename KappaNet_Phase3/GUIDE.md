# KappaNet Phase 3 · Confirmation, timing features and fresh challenge traffic

From a clone, use the [archived inputs](../artifacts/generated-traffic/README.md), [offline replay guide](../docs/reproduce.md), or [Colab packaging commands](../docs/notebook-packages.md).

This phase extends the Phase 2 offline experiment on Kali 192.168.64.6 and Ubuntu 192.168.64.8. Complete the stages in order. Each collection creates a new directory and prints its capture ZIP path. Keep the ZIPs and analysis outputs for the experiment report.

## 1. Prepare Ubuntu and the analysis environment

Copy KappaNet_Phase3.zip to Ubuntu's home directory and extract it.

    cd ~
    python3 -m zipfile -e KappaNet_Phase3.zip .

Keep the original HTTP service running in its own Ubuntu terminal.

    cd ~/KappaNet_PCAP
    python3 service.py

If that service is already running, continue using it. On Ubuntu, check SSH using the Kali username from Phase 2.

    ssh KALI_USERNAME@192.168.64.6 'python3 --version'

Ubuntu collection requires bash, ip, awk, curl, ssh, tcpdump, sudo and Python. Kali requires its running SSH server and Python. Keep both VMs awake. Leave other port-8000 experiments stopped during collection. Run each collector as your regular Ubuntu account. It requests sudo for tcpdump. UDP timing markers use port 18001. Collection uses the same private Ethernet route as Phase 2.

Analysis can run in Colab through Phase3.ipynb. Upload this code ZIP and the capture ZIP for the stage when prompted. For challenge analysis also upload bundle.joblib from development results. Use a fresh notebook runtime when switching dependency versions.

For local analysis, Python 3.11 or newer and an isolated environment are suitable.

    cd ~/KappaNet_Phase3
    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt

Commands below use this local environment. In Colab the notebook selects the matching analyzer automatically. Choose a new output directory for every local invocation.

## 2. Confirm Phase 2 on an independent collection

On Ubuntu:

    cd ~/KappaNet_Phase3/confirmation
    bash collect.sh KALI_USERNAME

Allow approximately 21 minutes. The printed archive is captures_phase2.zip in the new confirmation run directory. Analyze that exact ZIP, substituting its absolute path.

    cd ~/KappaNet_Phase3
    .venv/bin/python confirmation/analyze.py /absolute/path/to/captures_phase2.zip confirmation_results

Expect 120 windows, split into 45 training, 30 calibration and 45 test. This repeats the Phase 2 generator, feature definitions, model settings and calibration policy. The analysis fits the models on the new training sessions. It measures repeatability of the whole procedure. It does not evaluate the exact previously fitted models on additional data.

Read metrics.csv and by_group.csv. Compare the new results with the original Phase 2 measurements.

| Method | Original positive detections | Original ordinary false alarms |
|---|---:|---:|
| Peak rule | 3/9 | 1/36 |
| Isolation Forest | 7/9 | 1/36 |
| Logistic regression | 8/9 | 1/36 |
| Random Forest | 8/9 | 3/36 |

Record the new counts even if they are worse. Retain individual session and profile counts. This confirmation adds group reporting to the analyzer while preserving the Phase 2 fitting and threshold calculations.

## 3. Smoke-test the expanded workload

    cd ~/KappaNet_Phase3
    bash collect.sh KALI_USERNAME smoke

Analyze the printed captures_phase3.zip through the notebook or locally.

    .venv/bin/python analyze.py /absolute/path/to/captures_phase3.zip smoke_results

Expect six verified windows, one per profile. This takes about one minute. The smoke analyzer extracts features and checks counts. Inspect windows.csv to confirm idle rows contain zeros and other profiles have expected counts. Resolve extraction failures before the development collection.

## 4. Compare original and expanded features

    bash collect.sh KALI_USERNAME development

Allow about 26 minutes. Analyze its printed archive.

    .venv/bin/python analyze.py /absolute/path/to/captures_phase3.zip development_results

This creates 144 windows across eight sessions. There are 54 training windows, 36 calibration windows and 54 held-out development test windows. Each split has all six profiles. The test contains nine positive and 45 ordinary windows.

| Profile | Label | Generated behavior |
|---|---:|---|
| idle | 0 | No connections. |
| steady | 0 | Evenly spaced connections. |
| irregular | 0 | Random arrivals across the window. |
| short_cluster | 0 | Half the connections in one short cluster, with the remainder spread across the interval. |
| benign_multiple | 0 | Two or three broader clusters at varying positions. |
| repeated_cluster | 1 | Two or three compact clusters with approximately regular spacing. |

Non-idle windows select 8, 12, 16 or 20 requests. Profiles and volumes are randomly selected using logged session seeds. The two multiple-cluster profiles can overlap in measured features. Their labels come from the scheduled generator profile. The research target is recognition of compact repeated clustering among these scripted alternatives. Legitimate multiple bursts are included as ordinary examples. This experiment cannot infer malicious intent from timing alone.

Each session uses three windows per profile. Separate capture sessions supply the splits. Profile names, marker contents, seeds and timestamps never enter the models.

The base features are the Phase 2 total, fixed-bin peak, peak/total, active seconds and standard deviation of ten bin counts. Expanded features add the mean, standard deviation and maximum of consecutive SYN inter-arrival gaps, plus the rolling one-second peak and rolling peak/total. Gap values use seconds. For fewer than two packets, gap features are zero. Longest gap includes only gaps between observed packets, excluding idle time before the first and after the last arrival.

The rolling peak counts packets in [t, t+1) for every observed arrival t within the ten-second window. It is independent of fixed one-second bin alignment. Window boundaries still affect which packets are included.

Five methods are evaluated.

- Peak rule.
- Logistic regression with the base features.
- Logistic regression with expanded features.
- Isolation Forest with the base features.
- Isolation Forest with expanded features.

Logistic regression fits labeled training rows using StandardScaler fitted only on training data. Isolation Forest fits ordinary training rows. Each method calibrates its threshold on ordinary calibration rows at the higher 95th percentile, then alerts on strictly greater scores. The small calibration sample and ties can produce an observed rate different from 5%.

This design compares feature sets on identical traffic and session splits. Compare expanded versus base results within each model. The base features now operate on a changed workload, so differences from Phase 2 also reflect the new profiles.

Keep development_results/bundle.joblib. It stores every fitted model, preprocessing pipeline and threshold. This analyzer pins scikit-learn 1.8.0 and records analysis versions, script hashes and capture hashes in metadata.json. Load a bundle only if it came from your own analysis.

## 5. Collect and score a fresh challenge

Finish development analysis before opening challenge results. The challenge introduces new volumes (6, 10, 18 and 24), wider compact clusters, different spacing and a broader start-position range. Ordinary multiple clusters retain their overlapping generator family. Each challenge session uses four windows per profile.

    bash collect.sh KALI_USERNAME challenge

Allow about 21 minutes. The five challenge sessions produce 120 windows, including 20 positives and 100 ordinary windows. Analyze with the development bundle.

    .venv/bin/python analyze.py /absolute/path/to/captures_phase3.zip challenge_results --bundle development_results/bundle.joblib

All models and thresholds come from the development bundle. Challenge analysis performs scoring without fitting or recalibration. In Colab, upload the development bundle.joblib alongside the challenge capture ZIP and the Phase 3 code ZIP.

Compare all five methods using the preselected evaluation measures below. Any further feature or threshold changes informed by these results require another fresh evaluation collection.

## 6. Read and report the outputs

| Output | What to examine |
|---|---|
| windows.csv | Counts, timing features, session IDs, profiles and labels for every extracted window. |
| predictions.csv | Evaluation-window scores and alert decisions from each method. |
| metrics.csv | Overall confusion counts, recall, precision, false-positive rate and average precision, followed by session and profile rows. |
| metadata.json | Collection stage, dependency versions, hashes and thresholds. |
| bundle.joblib | Development-only saved fitted models and thresholds for challenge reuse. |

On profile rows, recall is blank when there are no positives, and false-positive rate is blank when there are no ordinary rows. Precision is blank when the method emits no alerts. Average precision is computed for groups containing both labels.

Prioritize positive detections out of 20 and ordinary false alarms out of 100 on the challenge. Check false alarms on benign_multiple and short_cluster separately, then examine lower-volume misses and variation across the five sessions. A higher recall accompanied by more false alarms is a tradeoff. Report the raw counts alongside the rates.

Append these details to the continuing report.

1. Run identifiers, session seeds, capture-quality checks and archive hashes.
2. Confirmation results alongside the Phase 2 reference.
3. Base versus expanded feature performance on the new development workload.
4. Frozen-model challenge results, overall and by session/profile.
5. One missed positive and one ordinary false alarm with their timing features.
6. Which feature set you would carry into a live comparison and why.

Twenty challenge positives remain a small sample. The generator family is shared between development and challenge, so describe this as a controlled workload shift. A subsequent live phase should compare eBPF and PCAP values on the same traffic and window boundaries before measuring alert delay.

## 7. Troubleshooting

If collection exits, retain its new run directory and inspect the last .log file. Check that the HTTP service responds and key-based SSH works. Failed SSH can leave a remote sender active until its scheduled session finishes. Wait for it to exit before retrying. Avoid concurrent collectors.

The extractor expects classic untagged Ethernet IPv4 PCAPs from the supplied capture command. A missing end marker, packet drops, incomplete profile counts or a mismatch between expected connections and SYNs stops analysis. Retransmissions can increase SYN counts. Diagnose the affected PCAP and collect a fresh run after resolving the issue.

If a challenge bundle reports a version mismatch, run with the scikit-learn version recorded during development. If a local output directory already exists, select a new name to preserve earlier results.
