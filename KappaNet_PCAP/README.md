# KappaNet · Detecting TCP bursts from packet captures

From a clone, use the [archived inputs](../artifacts/generated-traffic/README.md), [offline replay guide](../docs/reproduce.md), or [Colab packaging commands](../docs/notebook-packages.md).

Can an Isolation Forest distinguish closely clustered TCP attempts from ordinary requests at the same overall volume? Kali generates fresh HTTP connections. Ubuntu records packets on its private Ethernet interface. Colab processes the recordings after collection. Finish Parts 1–3 for the class project. Part 4 adds live eBPF monitoring.

## Part 1 · Verify one capture

1. Copy KappaNet_PCAP.zip to the home directory of both VMs through your UTM share. On each VM run the following. Start each additional terminal in the extracted directory.

       cd ~
       python3 -m zipfile -e KappaNet_PCAP.zip .
       cd ~/KappaNet_PCAP

2. On Ubuntu run `ip route get 192.168.64.6` and confirm the source is 192.168.64.8. On Kali run `ip route get 192.168.64.8` and confirm the source is 192.168.64.6. On Ubuntu check `tcpdump --version`. If missing, use `sudo apt install tcpdump` with Internet access. Packet capture and workload generation otherwise run on the private link.
3. **Ubuntu A** — start `python3 service.py` and leave it running. The HTTP service returns Ubuntu's timestamp on port 8000.
4. **Ubuntu B** — run `bash capture.sh smoke`. Wait for tcpdump to print **listening on** the private interface. **Kali** — run `python3 traffic.py smoke`. The sender opens a fresh socket for each request and records its receiver-side timing. Keep both VMs awake.
5. When Kali prints **Saved**, wait 15 seconds, then press Ctrl+C in Ubuntu B. Confirm tcpdump reports **0 packets dropped by kernel**. Record that number for every session. A nonzero count calls for a retake. To inspect a few packets run `tcpdump -nn -c 5 -r raw/smoke/traffic.pcap`.
6. Transfer Kali's `schedules/smoke/schedule.json` into Ubuntu's `raw/smoke/` using your shared folder. Run `python3 process.py --check smoke` on Ubuntu. Expect **2 verified windows**. This checkpoint needs only Python and tcpdump. Excess SYNs can occur with retransmissions; investigate large differences or other traffic from the same sender.

## Part 2 · Record the experiment

### Automated collection

The Ubuntu controller starts the HTTP service if needed, captures each session, runs its timed workload on Kali over SSH, waits 15 seconds, stops tcpdump, checks packet drops, retrieves the schedule and verifies the windows. It packages the completed run as captures.zip. Allow about 40 minutes. Each attempt gets a new run directory, so earlier recordings remain available.

**One-time SSH setup.** On Kali, install and start the SSH server:

```bash
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
whoami
```

Note the username printed by whoami. Both VMs need the project directory from the updated ZIP. On Ubuntu, run the following, replacing KALI_USERNAME with that username:

```bash
sudo apt install -y openssh-client tcpdump
test -f ~/.ssh/id_ed25519 || ssh-keygen -t ed25519
ssh-copy-id KALI_USERNAME@192.168.64.6
ssh KALI_USERNAME@192.168.64.6 'echo SSH-ready'
```

At the initial connection, check Kali's host-key fingerprint against the output of `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on Kali. For a key protected by a passphrase, load it with `ssh-add ~/.ssh/id_ed25519` before starting the controller. The SSH setup prompts for Kali's password once while installing the public key.

**Check the automation first**, from Ubuntu:

```bash
cd ~/KappaNet_PCAP
sudo --preserve-env=SSH_AUTH_SOCK python3 run_part2.py --kali-user KALI_USERNAME --smoke
```

It should report two verified windows. Then start all four experiment sessions with:

```bash
sudo --preserve-env=SSH_AUTH_SOCK python3 run_part2.py --kali-user KALI_USERNAME
```

If the project directory on Kali differs, add `--kali-dir /absolute/path/to/KappaNet_PCAP`. Keep both VMs awake and the Ubuntu terminal open. SSH runs under the Ubuntu account that invoked sudo. On completion the controller prints the path to the run's **captures.zip**. Copy that archive to your Mac and continue with Part 3. No manual schedule transfer is needed.

If the controller stops with an error, inspect sender.log or tcpdump.log in the printed run directory. Fix the reported issue and rerun the command to create a fresh attempt. Partial runs remain available for inspection. The controller checks the workload's exit status as well as its maximum expected duration. Duration alone cannot establish a valid capture. A sender interrupted through an SSH failure may continue until its scheduled block ends; wait for it to finish before starting another attempt.

### Manual collection alternative

Keep Ubuntu A running. For each row, start the Ubuntu B command first, wait for **listening on**, then start the Kali command. After Kali prints **Saved**, wait 15 seconds and stop tcpdump in B. Leave both terminals in ~/KappaNet_PCAP.

| Recording | Ubuntu B | Kali | Scheduled observations |
|---|---|---|---|
| Ordinary training | `bash capture.sh ordinary_train` | `python3 traffic.py ordinary_train` | 60 windows, 10 min |
| Ordinary calibration | `bash capture.sh ordinary_val` | `python3 traffic.py ordinary_val` | 60 windows, 10 min |
| Ordinary test | `bash capture.sh ordinary_test` | `python3 traffic.py ordinary_test` | 60 windows, 10 min |
| Controlled bursts | `bash capture.sh burst_test` | `python3 traffic.py burst_test` | 24 windows in three blocks, about 5 min |

Copy the schedules together. On Kali run `python3 -m zipfile -c schedules.zip schedules`. Transfer schedules.zip to Ubuntu's project directory. On Ubuntu run:

```bash
python3 -m zipfile -e schedules.zip .
for s in ordinary_train ordinary_val ordinary_test burst_test; do cp "schedules/$s/schedule.json" "raw/$s/"; done
python3 -m zipfile -c captures.zip raw
```

The resulting archive contains raw/session_name/traffic.pcap and raw/session_name/schedule.json for each session. Keep the original PCAPs. For a retake, move that session's raw directory on Ubuntu and schedules directory on Kali to unused backup names outside those trees, then repeat its row. Refresh the copied schedule and archive. The scripts use each recording's own timestamps.

## Part 3 · Extract features, train and evaluate

1. Transfer captures.zip to your Mac. Open the supplied KappaNet_PCAP.ipynb in Google Colab using **File → Upload notebook**. Select a CPU runtime. Run all cells, upload the original KappaNet_PCAP.zip and captures.zip when prompted, then download KappaNet_results.zip. The VMs may be offline during this stage.
2. Check the extraction counts: 60 training, 60 calibration, 60 ordinary test and 24 burst test. Each row covers a scheduled 10-second window. The extractor counts IPv4 TCP SYNs with ACK unset from Kali to Ubuntu on port 8000, including retransmissions. The three features are total SYNs, number of destination ports (one in this experiment), and SYNs in the busiest aligned second. Clock probes and unscheduled gaps are excluded. Labels come from the sender schedule. The internal label “attack” denotes a controlled burst.
3. Use results.md and timeline.png in the presentation. Compare burst windows detected out of 24 and ordinary false alarms out of 60. Each group of four windows has 8, 12, 16 and 20 requests in shuffled order. Ordinary arrivals spread over the interval; bursts cluster them together. The total-count rule tests volume, the peak rule tests timing directly, and Isolation Forest tests whether learning from the ordinary examples adds value. All thresholds use the same 5% calibration target and are frozen before testing. Report actual rates, which can differ because of ties. One ordinary false alarm changes the test rate by 1.7 percentage points.
4. Inspect test_predictions.csv for one disagreement among the methods. If all three agree, show one representative burst and compare its peak and total with an ordinary window. A simple rule winning is a valid result. These findings cover the scripted HTTP workload.

**Local alternative.** From the project directory on Ubuntu with raw/ populated (or extract captures.zip there), run:

```bash
python3 process.py --out windows
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python train.py --manifest windows/manifest.csv --out results --fpr 0.05
.venv/bin/python report.py results
```

Use Python 3.11 or newer compatible with scikit-learn 1.8 for training. Choose fresh output directories on reruns. The extraction milestone can be completed without installing the training dependencies.

## Part 4 · Optional live comparison

1. On Ubuntu use your BCC-compatible kernel. Check `/usr/bin/python3 -c 'from bcc import BPF'`. If needed, install `python3-bpfcc` and headers matching `uname -r`. Keep the HTTP service running.
2. In Ubuntu B start `bash capture.sh live_demo`. In a new Ubuntu terminal in the project folder, run `ip route get 192.168.64.6` and substitute the name after **dev** into `sudo /usr/bin/python3 collector.py live_demo --iface INTERFACE_NAME`. Wait for **Collecting**.
3. To see live decisions, extract your Colab results ZIP into the project directory (it contains results/model.joblib), or use your local results. Install the Part 3 training dependencies in Ubuntu's venv. In another Ubuntu terminal run `.venv/bin/python score.py --model results/model.joblib --input recordings/live_demo/windows.csv --out live.jsonl --follow`.
4. On Kali run `python3 traffic.py live_demo`. Wait 15 seconds after **Saved**, then stop both collectors. Check tcpdump drops and eBPF status, let the scorer finish pending rows, and stop it. Copy Kali's schedules/live_demo/schedule.json to Ubuntu's raw/live_demo/schedule.json.
5. Run `python3 process.py --check live_demo --compare recordings/live_demo/windows.csv`. Expect agreement across four scheduled windows. Inspect live.jsonl for alert decisions, model execution time and delay after each window closed. Clock probe rows may also appear in the live stream.

If no packets appear, confirm the private route, IP pair, service port and collector start order. If the extractor rejects a schedule, check that the capture and schedule came from the same attempt. Classic untagged Ethernet PCAP from the supplied capture command is the supported format.
