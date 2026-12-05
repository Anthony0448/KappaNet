# KappaNet Phase 2 · Detecting repeated connection clusters

From a clone, use the [archived inputs](../artifacts/generated-traffic/README.md), [offline replay guide](../docs/reproduce.md), or [Colab packaging commands](../docs/notebook-packages.md).
For this pilot, ask whether a classifier can recognize two separated clusters of HTTP connections while tolerating a single short cluster. A positive label means the scheduled repeated-cluster workload. All requests are ordinary GETs to your private service. Labels describe timing patterns, not malicious intent.

## 1. Prepare Ubuntu
Extract KappaNet_Phase2.zip in your home directory. Use the existing Ubuntu VM (192.168.64.8), Kali VM (192.168.64.6), and the SSH key set up for Part 2. On Ubuntu open one terminal and start the original HTTP service if it is not already running.

    cd ~/KappaNet_PCAP
    python3 service.py

In a second Ubuntu terminal:

    cd ~
    python3 -m zipfile -e KappaNet_Phase2.zip .
    cd KappaNet_Phase2
    bash collect.sh KALI_USERNAME --smoke

Replace KALI_USERNAME with your Kali login. Run as your normal Ubuntu user and enter the sudo password when prompted. Ubuntu needs bash, curl, tcpdump, ip, ssh and Python. Kali needs SSH and Python. The controller streams sender.py to Kali over SSH. Keep both VMs awake. UDP timing markers use port 18001 and require no listener. Use the private Ethernet interface with classic untagged IPv4 Ethernet capture. Pause other workloads targeting port 8000.

## 2. Verify one session
Copy the printed captures_phase2.zip to your Mac. Open Phase2.ipynb in Colab, run the cells, and upload the Phase 2 **code ZIP and capture ZIP**. A smoke run takes about one minute and should produce five verified windows, one per profile. Smoke mode only checks collection and extraction.

## 3. Run the full comparison
On Ubuntu, from ~/KappaNet_Phase2:

    bash collect.sh KALI_USERNAME

Allow about 22 minutes plus setup. The controller creates a fresh directory per attempt, records the seeds in collection.txt, and prints the archive path on success. No manual schedule transfer is needed. Use a fresh Colab runtime for the full archive. Alternatively, extract the code ZIP locally, install numpy pandas scikit-learn into a Python 3.11+ environment, and from the extracted directory run:

    python3 analyze.py /path/to/captures_phase2.zip phase2_results

Choose a new output directory each time. If collection fails, check the last session log and SSH/service availability. If analysis finds missing markers, drops, or SYN count differences, inspect that PCAP before collecting a fresh run. Retransmissions can increase measured counts.

## 4. Interpret the experiment
Each of eight separately captured sessions contains three shuffled windows for each of five profiles. Idle, steady, irregular, and single short clusters are labeled ordinary. Repeated clusters are positive. Non-idle windows independently draw 8, 12, 16 or 20 connections. Both clustered profiles can have similar totals and peaks. Markers identify scheduled receiver-side start times. Features use only SYN packets in the following ten seconds, divided into ten one-second bins relative to that marker. Idle concentration is zero. Check the exported windows before interpreting the scores.

Three sessions train (45 windows), two calibrate (30), and three test (45). Isolation Forest learns from ordinary training windows. Logistic regression and Random Forest learn from labeled training windows. Each uses total SYNs, peak count, peak/total, active seconds and standard deviation of per-second counts. The peak rule uses peak alone. Models never receive profile names, addresses, seeds or timestamps. Thresholds use the higher 95th percentile of ordinary calibration scores with a strict greater-than alert. Ties and small samples affect the observed false-alarm rate. The old peak threshold of 3 was calibrated on the earlier workload; the Phase 2 comparison recalibrates every method.

Read metrics.csv for recall, precision, false alarms and average precision. Empty precision means zero alerts. Compare false alarms on single short clusters alongside the number of repeated clusters detected (9 positive test windows). Inspect predictions.csv by session and profile for disagreements. Report raw counts, including when the rule wins. Compare methods on these same new sessions. Differences from Phase 1 also reflect changed workloads. This is a small pilot using the same generator in every split. For a generalization claim, freeze the design and run a fresh challenge with different cluster spacing and background traffic.

Append the run ID, collection seeds, feature definitions, threshold values, confusion counts and at least one disagreement to the iteration log. Keep raw PCAPs and outputs. A later live comparison should use identical window boundaries and bins in eBPF before assessing agreement.
