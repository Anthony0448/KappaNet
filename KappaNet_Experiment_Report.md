# KappaNet: TCP Burst Detection Experiment and Iteration Log

**Project:** Real Time eBPF Machine Learning Project  
**Baseline experiment date:** December 1, 2026  
**Report version:** 1.2  
**Status:** Phase 1 baseline, Phase 2 offline evaluation, and Phase 3 development and challenge completed. Live monitoring remains future work.

## 1. Purpose and research question

This project investigates whether network traffic timing can distinguish controlled TCP bursts from ordinary traffic, and whether a machine learning model provides an advantage over simple detection rules.

The initial experiment asks:

> Can an Isolation Forest trained on ordinary traffic identify closely clustered TCP connection attempts when ordinary traffic and burst traffic have the same overall connection volumes?

The broader project aims to extend offline analysis into live monitoring using eBPF, with possible firewall integration later. This report documents the completed offline experiment and its limitations. It is intended to be extended after each iteration, preserving the original results rather than replacing them.

## 2. Development of the approach

Earlier project planning considered collecting eBPF telemetry directly and using machine learning to identify anomalous network activity. Isolation Forest and LogBERT were discussed as possible approaches. Incremental learning and later firewall decisions were also considered.

To make the first milestone achievable and reproducible, the implemented baseline used packet captures followed by offline feature extraction. Kali generated a controlled workload, Ubuntu recorded it, and Google Colab performed model training and evaluation. This separated traffic collection, feature extraction, and modeling so that each part could be checked independently.

| Approach | Status in this iteration | Role or reason |
|---|---|---|
| Packet capture followed by offline processing | Implemented | Retains packets for repeatable extraction and later analysis. |
| Isolation Forest | Implemented and evaluated | Learns a baseline from ordinary feature vectors. |
| Total SYN-count rule | Implemented and evaluated | Tests whether traffic volume alone identifies bursts. |
| Peak-per-second rule | Implemented and evaluated | Tests whether a simple timing measure identifies bursts. |
| Live eBPF collection and scoring | Planned extension | Intended to reproduce the offline measurements during operation. |
| LogBERT | Discussed, not evaluated | No LogBERT result is available from this test. |
| Incremental learning or periodic retraining | Not evaluated | This baseline uses offline training and a frozen model. |
| Automatic firewall enforcement | Not implemented in this test | Detection must be evaluated before enforcement is introduced. |

Switching the first milestone to offline processing was a scope decision. It does not establish that eBPF is unsuitable for the later live phase.

## 3. Experimental environment

Two virtual machines communicated over a private local network:

| Component | Configuration and purpose |
|---|---|
| Kali Linux VM | Sender, IP address `192.168.64.6`; generates HTTP requests using `traffic.py`. |
| Ubuntu VM | Receiver, IP address `192.168.64.8`; hosts the HTTP service and records traffic. |
| HTTP service | `service.py`, TCP port `8000`; returns Ubuntu-side timestamps used by the workload. |
| Packet capture | `tcpdump`, started through the project capture workflow. |
| Automation | `run_part2.py` coordinates collection over SSH. |
| Offline processing | Project Python scripts and the supplied Google Colab notebook. |
| Model software | Results record scikit-learn version `1.8.0`. |
| Measurement interval | Scheduled 10-second windows. |

The experiment used fresh HTTP connections rather than a public intrusion dataset. The label `attack` in exported files means a deliberately generated burst in this laboratory workload; it does not establish that the traffic was a real attack.

Exact VM operating system builds, current kernel versions, CPU allocations, memory allocations, and installed tcpdump versions were not included in the supplied results archive. Future iterations should record these explicitly.

## 4. Collection and processing workflow

The project guide provided a smoke-test checkpoint, an automated collection route, and a manual collection alternative. The run archives shown during troubleshooting establish that the automated route produced both a smoke-test archive and a full experiment archive.

The automated workflow was designed to:

1. Start the Ubuntu HTTP service if needed.
2. Begin packet capture for one session.
3. Run the corresponding timed workload on Kali over SSH.
4. Wait 15 seconds after the workload finishes before stopping capture.
5. Check the capture log for packet drops.
6. Retrieve the sender schedule and verify scheduled windows against the capture.
7. Repeat for the experiment sessions and package the run as `captures.zip`.

Each attempt uses a separate run directory to preserve earlier recordings.

### Run artifacts identified

| Run directory | Archive contents identified | Use |
|---|---|---|
| `run_20261201_183647_wtg8n4r` | `raw/smoke/` capture, schedule, and logs | Initial smoke-test collection. |
| `run_20261201_183748_b6wcj6_m` | All four experiment sessions, each with capture, schedule, and logs | Full experiment used for the offline phase. |

The selected full archive was:

```text
~/KappaNet_PCAP/run_20261201_183748_b6wcj6_m/captures.zip
```

It contained `traffic.pcap`, `schedule.json`, `sender.log`, and `tcpdump.log` beneath each session directory. The user then completed the notebook workflow and supplied `KappaNet_results.zip` for review.

**Verification boundary:** The raw capture and controller logs were listed in the collection archive, but their contents were not supplied in the results archive reviewed for this report. Consequently, this report confirms the exported window counts and analysis outputs, but does not independently certify zero packet drops or reproduce the PCAP-to-window extraction.

## 5. Dataset and feature design

Four separate sessions provided the training, calibration, and evaluation data:

| Session | Purpose | Label | Windows | Scheduled observation time |
|---|---|---|---:|---:|
| `ordinary_train` | Fit the model | Benign | 60 | 10 minutes |
| `ordinary_val` | Calibrate thresholds | Benign | 60 | 10 minutes |
| `ordinary_test` | Measure ordinary false alarms | Benign | 60 | 10 minutes |
| `burst_test` | Measure burst detection | Attack / controlled burst | 24 | 4 minutes of windows |
| **Total** | | | **204** | **34 minutes of windows** |

The burst session included gaps between blocks and was scheduled to take about five minutes overall. Capture startup, clock probes, gaps, and post-workload waiting increase elapsed collection time beyond the observation time shown above.

Each group of four scheduled windows used 8, 12, 16, and 20 requests in shuffled order. Ordinary traffic spread requests across the interval; burst traffic clustered them. Matching total volumes was intentional: a detector should need timing information to distinguish these workloads.

The extractor counted IPv4 TCP SYN packets with ACK unset, from Kali to Ubuntu on destination port 8000, including retransmissions. Features came from scheduled windows; clock probes and unscheduled gaps were excluded by the documented processing workflow. Sender schedules supplied the labels and window timing.

| Feature | Definition | Observed role |
|---|---|---|
| `syn_packets` | SYN packet count in a 10-second window | Same volume range for both test classes. |
| `unique_dst_ports` | Number of distinct destination ports among selected packets | Always 1 in this workload; provides no class separation. |
| `peak_syn_per_second` | Largest SYN count in an aligned one-second bin within the window | Separates ordinary and burst test windows. |

Because extraction already selects destination port 8000, `unique_dst_ports` cannot describe a multiport scan in this experiment. A future multiport experiment would require changes to capture/extraction scope as well as traffic generation.

### Observed test feature combinations

| Session | SYNs per 10 seconds | Peak SYNs in one second | Number of windows |
|---|---:|---:|---:|
| Ordinary test | 8 | 1 | 15 |
| Ordinary test | 12 | 2 | 15 |
| Ordinary test | 16 | 2 | 15 |
| Ordinary test | 20 | 3 | 15 |
| Burst test | 8 | 8 | 6 |
| Burst test | 12 | 12 | 6 |
| Burst test | 16 | 12 | 6 |
| Burst test | 20 | 12 | 6 |

The training and calibration files each contained only four distinct feature vectors across their 60 rows. This repetition limits the diversity of the learned ordinary baseline.

## 6. Detection approaches

### 6.1 Total SYN-count rule

This baseline alerts when a window's SYN count exceeds the calibrated count threshold. The recorded threshold was **20 SYNs per 10 seconds**. It tests whether simple volume is sufficient.

### 6.2 Peak-per-second rule

This baseline alerts when the busiest second exceeds the calibrated peak threshold. The recorded threshold was **3 SYNs per second**. It directly measures short-term clustering.

### 6.3 Isolation Forest

Isolation Forest was fitted on ordinary training windows using the three listed features. The saved schema records `numpy.log1p` preprocessing. Ordinary calibration windows established an anomaly-score alert threshold of **0.5595463717445083**.

The model was then evaluated on the separate ordinary and burst test sessions. Test labels were used to evaluate performance rather than fit the ordinary baseline. The results demonstrate that no test anomaly score exceeded the saved threshold.

The supplied schema does not record all model hyperparameters or the random seed. These should be recorded from the training implementation in a future reproducibility update; they should not be inferred from the result files alone.

### Calibration policy

All three approaches used the same nominal **5% ordinary calibration false-alarm target**, with thresholds frozen before testing. Each actually produced **0 false alarms out of 60 calibration windows**. A target rate is not a guarantee of an exact observed rate, particularly with small samples and tied feature values or scores.

## 7. Results

### Held-out detection performance

| Method | True positives | False negatives | False positives | True negatives | Burst recall | Ordinary false-positive rate |
|---|---:|---:|---:|---:|---:|---:|
| Total SYN-count rule | 0 | 24 | 0 | 60 | 0% | 0% |
| Peak-per-second rule | 24 | 0 | 0 | 60 | 100% | 0% |
| Isolation Forest | 0 | 24 | 0 | 60 | 0% | 0% |

The peak rule also achieved 100% precision on this test. Precision is undefined for the other two methods because neither emitted any alerts; the exported metrics correctly store it as `null`.

The exported average precision values, which assess score ranking rather than the selected operating threshold, were:

| Method | Average precision across all 84 test windows |
|---|---:|
| Total SYN-count rule | 0.2857 |
| Peak-per-second rule | 1.0000 |
| Isolation Forest | 0.3477 |

Average precision is not accuracy. The burst fraction in this test was 24/84, or approximately 0.2857, providing context for these ranking results.

### Isolation Forest score evidence

| Item | Anomaly score |
|---|---:|
| Alert threshold | 0.5595463717445083 |
| Ordinary test minimum | 0.5010375726278373 |
| Ordinary test maximum | 0.5595463717445083 |
| Burst test minimum | 0.5299844816927403 |
| Burst test maximum | 0.5485634145694869 |

All burst scores fell below the threshold, and the ordinary maximum equaled the threshold without producing an alert. This explains the observed absence of Isolation Forest alerts. The model did not rank every burst above every ordinary example either, so this is more than a reporting issue caused by one threshold value.

### Representative comparison

An ordinary test window contained **16 SYNs with a peak of 2 per second**. A burst test window also contained **16 SYNs**, but its peak was **12 per second**. Both fell within the same total-volume range. The peak rule detected the burst; the count rule and Isolation Forest did not.

## 8. What did not work and what was resolved

### 8.1 Manual schedule-copy commands after automated collection

After automated collection, the manual instructions were also attempted:

```bash
python3 -m zipfile -e schedules.zip .
for s in ordinary_train ordinary_val ordinary_test burst_test; do
  cp "schedules/$s/schedule.json" "raw/$s/"
done
python3 -m zipfile -c captures.zip raw
```

Ubuntu reported `cp: cannot stat ... No such file or directory` for all four expected schedule paths. This establishes that those paths were unavailable; the exact contents of the separate `schedules.zip` were not subsequently established.

The resolution was to locate the controller-created archives using `find run_* -type f -name captures.zip` and list each archive. The full automated run already contained every required capture and schedule. Manual transfer was therefore unnecessary for that run. The archive inside the full run directory was selected instead of relying on the root-level archive created after the copy errors.

**Lesson:** Treat the automated and manual collection routes as alternatives. After successful automation, use the archive printed by the controller.

### 8.2 Total-volume detection missed every burst

The count rule detected **0 of 24** bursts. Both ordinary and burst test traffic stayed between 8 and 20 SYNs per 10-second interval, so the count threshold could not separate them.

This outcome is consistent with the experimental design: volume was matched deliberately. It supports the need to examine timing for this particular anomaly.

### 8.3 Isolation Forest missed every burst

Isolation Forest also detected **0 of 24** bursts. It produced no ordinary false alarms, but this does not constitute a useful detector at the selected threshold because it also emitted no burst alerts.

The precise root cause has not been isolated. Relevant observations are the four distinct ordinary training vectors, a constant destination-port feature, overlapping test score ranges, and a threshold at the highest observed ordinary test score.

Possible explanations to investigate include inadequate feature representation, sparse ordinary behavior, and how this fitted model scores values beyond the ordinary peak range. These are hypotheses, not confirmed diagnoses. A new iteration should test them explicitly.

### 8.4 Methods discussed but not tested

No results in this archive establish whether LogBERT, online learning, alternative anomaly detectors, live eBPF scoring, or firewall enforcement would work. These approaches should remain marked as untested rather than described as failures.

## 9. Interpretation and limitations

The supported conclusion is that **short-term timing separated the scripted workloads, and the simple peak rule outperformed the tested Isolation Forest configuration**.

The test does not demonstrate broad malicious-traffic detection. Both classes used one sender, one receiver, one destination port, a narrow set of request volumes, and scripted behavior. Legitimate bursts were not evaluated as a separate benign challenge, so the perfect peak-rule result may not hold on realistic services.

The sample contains only 60 ordinary test windows and 24 burst windows. One additional ordinary false alarm would change the measured false-positive rate by approximately 1.7 percentage points. Zero observed false alarms does not establish a zero underlying false-alarm probability.

Other limitations include repeated feature vectors, possible sensitivity to aligned one-second boundaries, and the need to inspect raw logs before certifying capture quality. Runtime latency, resource overhead, long-running stability, and live/offline feature agreement were not measured in this iteration.

The current model should not be represented as a successful burst detector or used as the basis for automatic blocking on the strength of these results.

## 10. Next iteration plan

1. **Preserve the baseline.** Retain the original PCAPs, schedules, capture logs, results ZIP, model, notebook, and source scripts. Record code versions and complete run configuration.
2. **Check collection quality.** Review each session's `tcpdump.log` and verification output. Record packet-drop counts, extraction checks, and any retries.
3. **Investigate model behavior.** Plot features and anomaly scores together, check which feature changes affect scores, and reproduce the threshold calculation. Preserve the original test results while doing this analysis.
4. **Specify one follow-up modeling change.** For example, test burst concentration, `peak_syn_per_second / syn_packets`, with an explicit policy for empty windows. This feature is proposed, not yet evaluated. Remove the constant port feature if the workload remains single-port.
5. **Broaden ordinary behavior.** Include varied request timing, longer idle periods, and legitimate clustered requests so that a burst alone does not always mean an anomaly.
6. **Collect fresh train/calibration/test sessions.** The existing test set has now informed development decisions; it can remain a diagnostic regression set, but final improvement claims need new held-out data.
7. **Compare against the same simple baselines.** Use the same calibration policy and report raw confusion counts alongside rates. A model should demonstrate a measurable benefit rather than merely match a rule.
8. **Add live eBPF comparison.** First verify that eBPF and PCAP produce matching scheduled-window features, then measure scoring delay and overhead. Keep firewall actions as a separate later milestone.

These are proposed experiments. No result for them is included in this report.

## 11. Artifact inventory and evidence

The reviewed analysis source was `KappaNet_results.zip`, containing:

| Artifact | Purpose |
|---|---|
| `windows/manifest.csv` | Associates each session with its label and split. |
| `windows/ordinary_train.csv` | 60 extracted training windows. |
| `windows/ordinary_val.csv` | 60 extracted calibration windows. |
| `windows/ordinary_test.csv` | 60 extracted ordinary test windows. |
| `windows/burst_test.csv` | 24 extracted burst test windows. |
| `results/test_predictions.csv` | Features, labels, anomaly scores, and each method's alerts for 84 test windows. |
| `results/metrics.json` | Thresholds, confusion counts, rates, and ranking metrics. |
| `results/feature_schema.json` | Feature order, preprocessing, interval, thresholds, and scikit-learn version. |
| `results/results.md` | Generated summary of held-out results. |
| `results/timeline.png` | Generated alert timeline for presentation or review. |
| `results/model.joblib` | Saved fitted model artifact. |

Numerical findings in this report were checked against the exported CSV and JSON files. The model artifact was not executed or retrained during report preparation. The collection workflow description comes from the current project guide; the transfer error and run selection come from the terminal outputs shared during this test.

## 12. Continuing experiment log

Keep Iteration 1 unchanged as the baseline. Append future results below and update the status table.

| Iteration | Date | Main change | Evaluation data | Outcome |
|---|---|---|---|---|
| 1 | December 1, 2026 | Offline PCAP baseline; three features; two rules and Isolation Forest | 60 ordinary and 24 burst test windows | Peak rule: 24/24 bursts, 0/60 false alarms. Isolation Forest and count rule: 0/24 bursts, 0/60 false alarms. |
| 2 | December 2, 2026 | Varied HTTP profiles, five timing and volume features, and two supervised classifiers | 36 ordinary and 9 repeated-cluster test windows | Logistic regression: 8/9 detected and 1/36 false alarms. Peak rule: 3/9 and 1/36. See Section 13. |
| 3 | December 2, 2026 | Arrival gaps, rolling peak, and a frozen-model challenge | 54 development test windows and 120 challenge windows | Expanded logistic regression detected 7/20 challenge positives with 0/100 ordinary false alarms. Original logistic regression detected the same positives with 2/100 false alarms. See Section 14. |

### Template for each future iteration

**Iteration number and date:**  
**Research question or hypothesis:**  
**Change from the previous iteration:**  
**Reason for the change:**  
**Code version, environment, model settings, and random seed:**  
**Capture/run identifiers and artifact locations:**  
**Traffic scenarios and split sizes:**  
**Capture drops, extraction checks, and excluded data:**  
**Features and preprocessing:**  
**Calibration policy and final frozen thresholds:**

| Method | TP | FN | FP | TN | Recall | False-positive rate | Other relevant measurements |
|---|---:|---:|---:|---:|---:|---:|---|
| Count baseline | | | | | | | |
| Peak baseline | | | | | | | |
| Model under test | | | | | | | |

**What worked:**  
**What failed or remained unresolved:**  
**Evidence and representative examples:**  
**Limitations and possible confounders:**  
**Decision and next experiment:**

## 13. Phase 2 experiment — Repeated connection clusters

**Experiment date:** December 2, 2026  
**Status:** Offline collection, extraction, and evaluation completed.

### 13.1 Purpose and changes from Phase 1

Can an offline model detect two separated clusters of HTTP connections while tolerating a single short cluster during ordinary use? Phase 1 showed that a peak threshold could detect all 24 scripted bursts when ordinary traffic was spread out. Phase 2 added idle, irregular, and short-cluster ordinary traffic so both classes could have similar peak rates and total volumes. It also tested supervised learning alongside the peak baseline and Isolation Forest.

The positive label was assigned to the scheduled repeated-cluster profile. The experiment measures recognition of that pattern in a controlled HTTP workload. A cluster by itself says little about the intent of the sender.

### 13.2 Environment and collection

Kali (`192.168.64.6`) opened a fresh TCP connection for each HTTP GET to Ubuntu's Phase 1 service (`192.168.64.8:8000`). The Phase 2 controller, `collect.sh`, ran `sender.py` on Kali over SSH and captured on Ubuntu with `tcpdump`. Kali sent a UDP marker to port 18001 before each window. The marker supplied a window index, workload profile, and expected request count. Ubuntu's capture timestamp for the marker provided the start time, so extraction used one clock for both boundaries and packet arrivals. The markers carried evaluation metadata and were excluded from the model inputs.

Each session contained 15 ten-second windows, three per profile in shuffled order. Non-idle windows drew from 8, 12, 16, or 20 requests. The idle profile sent none. Separate sessions with different seeds were assigned to training, calibration, and test.

| Split | Sessions | Ordinary windows | Repeated-cluster windows | Use |
|---|---|---:|---:|---|
| Training | `train_0`–`train_2` | 36 | 9 | Fit the models. Isolation Forest used only the ordinary rows. |
| Calibration | `val_3`–`val_4` | 24 | 6 | Set thresholds from the 24 ordinary rows. |
| Test | `test_5`–`test_7` | 36 | 9 | Evaluate frozen scores and thresholds. |
| **Total** | **8 sessions** | **96** | **24** | **120 windows** |

All eight logs reported zero packets dropped by the kernel. Running `analyze.py` against the supplied `captures_phase2.zip` verified the marker sequence, expected profile counts, and SYN counts for all 120 windows. No windows were excluded in this analysis. The capture archive contains one PCAP and one capture log per session, plus the seeds in `collection.txt`.

### 13.3 Features and detection approaches

The extractor counted initial IPv4 TCP SYN packets (SYN set and ACK clear) from Kali to Ubuntu on port 8000. For each ten-second window, it divided the arrival times into ten fixed one-second bins and computed:

| Feature | Definition |
|---|---|
| Total | Number of SYN packets in the window. |
| Peak | Largest count in any of the ten bins. |
| Peak share | Peak divided by total, defined as zero for an idle window. |
| Active seconds | Number of bins containing at least one SYN. |
| Standard deviation | Population standard deviation of the ten bin counts, including empty bins. |

The new training split contained 29 distinct feature vectors across its 45 rows. The constant destination-port count from Phase 1 was dropped. The peak rule used only the peak feature. Isolation Forest used all five features and fit only ordinary training windows. Logistic regression standardized the features using the training data. Random Forest used 150 trees and a minimum of two samples per leaf. Both classifiers fit the labeled training split. The two forest models used random seed 42.

For each method independently, the alert threshold was the 95th percentile of ordinary calibration scores using the higher observed value. An alert required a score strictly above the threshold. With 24 ordinary calibration windows and tied scores, the realized false-alarm rate can differ from 5%.

### 13.4 Results on the held-out sessions

| Method | Threshold | TP | FN | FP | TN | Recall | Precision | Ordinary false-positive rate | Average precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Peak rule | 8 | 3 | 6 | 1 | 35 | 33.3% | 75.0% | 2.8% | 0.574 |
| Isolation Forest | 0.583675 | 7 | 2 | 1 | 35 | 77.8% | 87.5% | 2.8% | 0.837 |
| Logistic regression | 0.287977 | 8 | 1 | 1 | 35 | 88.9% | 88.9% | 2.8% | 0.939 |
| Random Forest | 0.201140 | 8 | 1 | 3 | 33 | 88.9% | 72.7% | 8.3% | 0.930 |

Logistic regression detected five more repeated-cluster windows than the peak rule at the same ordinary false-alarm count. It matched Random Forest's recall with two fewer false alarms. Isolation Forest detected seven of nine positive windows. Its Phase 1 configuration detected none, but the workload and feature set both changed, so the two results do not isolate the cause.

Every false alarm came from the nine ordinary single short-cluster windows. The peak rule, Isolation Forest, and logistic regression each flagged one. Random Forest flagged three.

### 13.5 Errors and unresolved questions

- **Peak overlap.** The observed peak ranged from 3 to 10 SYNs per second for both clustered profiles. In `test_5`, window 7 was an ordinary short cluster with a peak of 10, which triggered the peak rule and Isolation Forest. A repeated cluster in the same session, window 2, peaked at exactly 8. The strict peak threshold missed it, while all three models detected it.
- **Common miss at low volume.** In `test_6`, window 9 contained eight SYNs, a peak of three, and four active seconds. All four methods missed it. Logistic regression detected two of the three repeated clusters in this session, compared with one for Isolation Forest and zero for the peak rule.
- **Residual ordinary false alarm.** In `test_5`, window 4 was an ordinary short cluster with 16 SYNs and a peak of eight. Logistic regression flagged it. Fixed one-second bins can change the measured peak and active seconds when a cluster falls across a bin boundary. The contribution of bin alignment to the observed errors still needs a controlled check.

The test included only nine positive windows, so one window changes recall by 11.1 percentage points. All splits came from the same traffic generator, sender, receiver, and HTTP service. These results describe this scripted pilot. Independent workload generalization and live eBPF feature agreement remain open.

### 13.6 Reproducibility and next iteration

The primary evidence is `captures_phase2.zip` (eight PCAPs, eight capture logs, and `collection.txt`). Running the Phase 2 `analyze.py` against it produced `windows.csv`, `predictions.csv`, and `metrics.csv`. These provide the extracted features and profiles, per-window scores and decisions, and aggregate metrics respectively.

1. Collect another independent run with the Phase 2 feature set and calibration policy frozen. Report results by session and ordinary profile.
2. Keep the peak rule, logistic regression, and Isolation Forest in the comparison. Test whether arrival gaps and a rolling one-second peak improve on the fixed bins, with particular attention to the low-volume miss.
3. Vary volume, spacing, and window alignment in a fresh challenge set. Include legitimate clustered traffic to test whether the alert definition matches the intended operational behavior.
4. Compare live eBPF features with PCAP features on the same traffic before comparing alert agreement, data loss, and end-to-end delay.

## 14. Phase 3 experiment — Timing features and workload shift

**Experiment date:** December 2, 2026  
**Status:** Offline development and challenge evaluation completed. An independent Phase 2 confirmation result was not supplied.

### 14.1 Purpose and experimental design

Phase 2 showed that logistic regression could distinguish many scripted repeated clusters from ordinary traffic, including a single short cluster. Phase 3 asked whether features derived from packet arrival times could improve that comparison when ordinary traffic also included multiple clusters. A separate challenge tested the fitted models on fresh traffic with different volumes and timing.

Both runs used ordinary HTTP GET requests from Kali (`192.168.64.6`) to the Ubuntu test service (`192.168.64.8:8000`). The Phase 3 collector retained the Phase 2 workflow of receiver-side packet capture and UDP markers for ten-second windows. The analyzer counted inbound TCP SYN packets and derived model features from their arrival times. The marker labels identified the scheduled traffic profile and were excluded from the model inputs.

The workload contained five ordinary profiles (idle, steady, irregular, single short cluster, and broader multiple clusters) and one positive profile (repeated compact clusters). The positive label represents the scheduled connection pattern in this lab. Broader multiple clusters were ordinary examples because multiple bursts can also occur in normal workloads.

| Run and split | Sessions | Ordinary windows | Positive windows | Purpose |
|---|---:|---:|---:|---|
| Development training | 3 | 45 | 9 | Fit each model. |
| Development calibration | 2 | 30 | 6 | Set each alert threshold using the ordinary rows. |
| Development test | 3 | 45 | 9 | Compare methods on held-out sessions from the development workload. |
| Challenge | 5 | 100 | 20 | Score fresh sessions with the saved fitted models and thresholds. |

The development run used 8, 12, 16, or 20 connections per non-idle window. The challenge used 6, 10, 18, or 24 and changed the positive profile’s spacing, cluster duration, and range of start positions. All profiles came from the same lab traffic generator. The challenge measures robustness to this controlled shift.

### 14.2 Features, models, and calibration

The original features were total SYN count, maximum count in a fixed one-second bin, the ratio of that peak to total SYNs, the number of active bins, and the standard deviation of bin counts. The expanded set added the mean, standard deviation, and maximum of consecutive arrival gaps, plus the rolling one-second peak and its ratio to total count. The rolling peak starts a one-second interval at each packet arrival and takes the largest count, reducing dependence on where fixed bin boundaries fall. Gap statistics were set to zero for windows with fewer than two arrivals.

The comparison included a fixed-bin peak rule and two versions each of logistic regression and Isolation Forest, trained with the original or expanded feature set. Logistic regression used standardized features, with the scaler learned from training rows. Isolation Forest fit the ordinary training rows only. A per-method threshold came from the 95th percentile of ordinary calibration scores using the higher observed value, and an alert required a strictly greater score. The development bundle stored the fitted preprocessing, models, and thresholds for challenge scoring.

### 14.3 Held-out development results

| Method | Threshold | TP | FN | FP | TN | Recall | Ordinary false-positive rate | Average precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Peak rule | 11 | 0 | 9 | 0 | 45 | 0.0% | 0.0% | 0.366 |
| Logistic regression, original | 0.540322 | 3 | 6 | 0 | 45 | 33.3% | 0.0% | 0.700 |
| Logistic regression, expanded | 0.485422 | 3 | 6 | 1 | 44 | 33.3% | 2.2% | 0.805 |
| Isolation Forest, original | 0.636611 | 0 | 9 | 0 | 45 | 0.0% | 0.0% | 0.351 |
| Isolation Forest, expanded | 0.599729 | 0 | 9 | 0 | 45 | 0.0% | 0.0% | 0.309 |

The expanded logistic model improved the ranking of positive windows, as measured by average precision. At the calibrated thresholds both logistic models detected the same three positives. The expanded model falsely alerted on one ordinary multiple-cluster window in `test_6`. That window contained 16 connections and had a longest arrival gap of about 4.96 seconds, showing that a long gap also occurs in ordinary clustered traffic. Both logistic models detected two positives in `test_5`, zero in `test_6`, and one in `test_7`.

### 14.4 Frozen-model challenge results

| Method | TP | FN | FP | TN | Recall | Precision | Ordinary false-positive rate | Average precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Peak rule | 3 | 17 | 3 | 97 | 15% | 50.0% | 3% | 0.345 |
| Logistic regression, original | 7 | 13 | 2 | 98 | 35% | 77.8% | 2% | 0.595 |
| Logistic regression, expanded | 7 | 13 | 0 | 100 | 35% | 100.0% | 0% | 0.632 |
| Isolation Forest, original | 3 | 17 | 3 | 97 | 15% | 50.0% | 3% | 0.311 |
| Isolation Forest, expanded | 4 | 16 | 3 | 97 | 20% | 57.1% | 3% | 0.398 |

The two logistic models detected exactly the same seven positives. Detections by both were 1, 1, 2, 1, and 2 out of four across the five challenge sessions. The expanded features removed the original logistic model’s two false alarms, both on ordinary single short clusters. All five methods accepted all 20 ordinary multiple-cluster windows. Expanded Isolation Forest picked up one additional positive compared with its original version, with three ordinary false alarms in each case.

| Connections per positive challenge window | Positive windows | Detected by either logistic model |
|---:|---:|---:|
| 6 | 7 | 0 |
| 10 | 3 | 0 |
| 18 | 6 | 3 |
| 24 | 4 | 4 |

### 14.5 Interpretation and next experiment

The expanded logistic model had the strongest challenge result at the tested thresholds. Its advantage over the original logistic model was fewer ordinary false alarms, while both missed 13 of 20 positives, including every positive window with six or ten connections. The observed detection rate was higher at larger volumes. The data do not isolate connection volume as the cause because spacing, duration, and start positions also varied.

The development and challenge results show different false-alarm outcomes for the expanded features. The development test had one additional false alarm with those features, while the challenge had two fewer. With 20 challenge positives and 100 ordinary windows, these figures describe the tested lab workload. The lower recall than in Phase 2 is a comparison across different traffic designs and feature sets.

The next experiment should balance volume across the non-idle profiles and test a simple cluster rule alongside logistic regression. Features such as the number of clusters, connections and duration per cluster, and consistency of spacing can represent the repeated pattern more directly. Choose any gap cutoff and alert thresholds using development sessions, then evaluate once on fresh held-out sessions. Carry the frozen Phase 3 expanded logistic model forward as a reference. Report counts by volume and ordinary traffic profile to show whether gains on small repeated clusters come with more false alarms.

### 14.6 Evidence and reproducibility

The results were verified from `KappaNet_phase3_development_results.zip` and `KappaNet_phase3_challenge_results.zip`. Each archive includes extracted windows, predictions, metrics, and run metadata. The development archive also includes `bundle.joblib`. The challenge bundle hash matches that file. The two runs report identical script hashes and thresholds, with scikit-learn 1.8.0. The confusion counts were recomputed from the exported scores at the recorded thresholds. The supplied archives contain analysis exports, so raw packet captures and capture logs were not independently inspected for this entry.
