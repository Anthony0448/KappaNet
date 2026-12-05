# KappaNet Phase 4

From a clone, use the [archived inputs](../../../artifacts/generated-traffic/README.md), [offline replay guide](../../../docs/reproduce.md), or [Colab packaging commands](../../../docs/notebook-packages.md).

Phase 4 tests whether explicit temporal cluster features help identify low-volume repeated clusters in benign HTTP traffic. All traffic stays between Kali `192.168.64.6` and Ubuntu `192.168.64.8`. Ubuntu starts an HTTP service on TCP 8000, saves one bidirectional PCAP per session, and drives Kali over SSH. Ubuntu acknowledges receiver-timed markers on UDP 18001.

## Prepare the two VMs

Copy `KappaNet_Phase4_v2.zip` from the Mac to Ubuntu's home directory using UTM file sharing. Ubuntu needs Python 3, tcpdump, curl, the OpenSSH client, and unzip. If any are missing, install them while Ubuntu has package access:

```bash
sudo apt install -y python3 tcpdump curl openssh-client unzip
```

If the Phase 3 and CIC smoke tests already ran over SSH, Kali needs no new package or script. Otherwise, on **Kali**, start SSH:

```bash
sudo systemctl start ssh
ip -br -4 addr
```

Install `openssh-server` on Kali if the SSH service is missing. If key-based access has never been set up, run `ssh-copy-id anthony@192.168.64.6` on **Ubuntu** after creating a key if necessary. Verify Kali's host key on the first connection.

## Collect and check the smoke run

On **Ubuntu**:

```bash
cd ~
unzip -n KappaNet_Phase4_v2.zip
cd ~/KappaNet_Phase4_v2
ssh -o BatchMode=yes anthony@192.168.64.6 'python3 --version'
bash collect.sh anthony smoke
```

The smoke run takes about one minute and exercises six windows and 64 SYN observations. The collector checks the exact schedule, HTTP response journal, marker sequence, SYN counts, and kernel drop count before writing `captures_phase4.zip`. If port 8000 is occupied, stop your old Phase 1–3 service before retrying. A failed session keeps raw files in the printed run directory. Check its `*.sender.err.log`, `*.tcpdump.log`, and `service.log` for failure details.

Kali waits for an acknowledgment before each window and retries an unanswered marker up to twice. If it reports a missing acknowledgment, check connectivity on UDP 18001 between the two VMs. If capture validation reports missing markers despite acknowledgments, inspect the raw capture with `python3 extract.py RUN_DIRECTORY SESSION --markers`. This command also lists the markers from an original Phase 4 attempt.

Each invocation prints the full capture ZIP path on its last line. Use UTM file sharing to transfer it, or run the following on the **Mac** if Ubuntu accepts SSH from the Mac. Keeping a distinct destination avoids overwriting another stage's ZIP.

```bash
printf 'Paste the capture ZIP path printed on Ubuntu: '
read -r ubuntu_zip
scp "anthony@192.168.64.8:$ubuntu_zip" ~/Downloads/phase4_smoke.zip
```

Open the updated `Phase4.ipynb` in Colab, use a CPU runtime, and upload `KappaNet_Phase4_v2.zip` followed by the new smoke capture ZIP at its separate prompt. Confirm that analysis reports six windows and 64 SYN observations. Colab downloads a smoke results ZIP. The smoke stage writes features and validation metadata without fitting models.

## Collect development data and freeze the model

On **Ubuntu**, after the smoke passes:

```bash
cd ~/KappaNet_Phase4_v2
bash collect.sh anthony development
```

Allow about **34 minutes** for eight sessions and 192 windows. Transfer the printed archive to the Mac, then upload the project and development capture ZIPs in the notebook. Save the results ZIP and extract `bundle.joblib` from it before collecting the challenge. The development export includes three test sessions with 12 positive and 60 benign windows. Review `gap_selection.csv`, `metrics.csv`, and `metadata.json` for the selected cutoff, test results, and calibration counts.

## Collect and score the independent challenge

On **Ubuntu**, after saving the frozen bundle:

```bash
cd ~/KappaNet_Phase4_v2
bash collect.sh anthony challenge
```

Allow about **21 minutes** for five sessions and 120 windows. Upload the project ZIP, challenge capture ZIP, then the frozen Phase 4 `bundle.joblib` at the third Colab prompt. Challenge analysis checks the development contract and applies the saved feature gap, models, and thresholds. Compare the 20 positives and 100 benign windows overall, the 6- and 10-SYN strata, and false alarms on `benign_multiple`.

For offline CLI analysis, run these from the extracted package directory on the **Mac** or your analysis machine with Python 3.13 installed. Use the actual capture paths and fresh output directories.

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python analyze.py ~/Downloads/phase4_smoke.zip phase4_smoke_results
python analyze.py ~/Downloads/phase4_development.zip phase4_development_results
python analyze.py ~/Downloads/phase4_challenge.zip phase4_challenge_results \
  --bundle phase4_development_results/bundle.joblib
```

## Workload and model contract

- Full sessions have one window for every active profile at **6, 10, 18, and 24 SYNs**, plus four idle windows. Repeated clusters are the positive class. The paired templates reuse profile geometry within a session across the four volumes with new within-group jitter. Idle windows have their own metrics. Development and challenge use fixed disjoint seeds and different timing ranges at the same supported volumes.
- Each new HTTP request uses a fresh TCP connection at its planned offset. The ten-second window begins at the receiver's PCAP timestamp for the acknowledged marker attempt and excludes its end boundary. Volume is the count of incoming initial-flag SYN observations, including retransmissions if present. A SYN count mismatch rejects the session. The PCAP retains response traffic and teardown, and the feature extractor selects incoming SYNs and markers.
- The receiver marker cadence, observation filter, and baseline feature formulas come from [Phase 3](../../../KappaNet_Phase3/GUIDE.md). Phase 4 calculates time boundaries in integer nanoseconds.
- Candidate cluster gaps are **0.25, 0.45, and 0.65 seconds**. A gap strictly greater than the cutoff starts a new cluster. Equal gaps stay in the current cluster. Empty windows have zero features and singletons have zero duration. Start-spacing variability needs at least three clusters, and the schema includes a flag indicating when it is defined.
- Gap choice uses leave-one-training-session-out scoring of cluster logistic regression. Provisional thresholds use benign rows from the training folds. Choose the gap with the most low-volume positives detected, then the fewest non-idle false alarms, then the most overall positives detected, then the smallest gap. The two calibration sessions set final thresholds at the higher 95th percentile of benign scores, with alerts strictly above the threshold.
- Compare total, peak and cluster rules, four logistic-regression representations, and Isolation Forest fitted on benign training windows. Cluster-only logistic regression excludes raw volume and mean cluster size. The packaged Phase 3 logistic reference uses its original scaler, model and threshold. Its bundle hash is checked before loading.
- Each result includes `windows.csv`, `feature_schema.json`, `duplicates.csv`, and `metadata.json`. Development and challenge include `predictions.csv`, `metrics.csv`, and `volume_pairs.csv`. Development includes `gap_selection.csv` and `bundle.joblib`. Empty precision, recall, false-alarm rate, or AP cells indicate an undefined metric for that group.
- Keep the archive, results, and frozen bundle together. Use a fresh output directory for each attempt. Synthetic mechanics checks and the smoke collection establish workflow behavior. Use the real development and challenge captures for scientific results.
