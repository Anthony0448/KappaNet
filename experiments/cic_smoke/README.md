# CICFlowMeter benign HTTP smoke test

Ubuntu records one full, bidirectional `traffic.pcap` while driving Kali over SSH. The run sends 12 ordinary HTTP GETs from Kali `192.168.64.6` to a temporary Ubuntu service on `192.168.64.8:18080`. Kali only needs SSH and Python 3. Ubuntu stops the service after collection and verifies that both sets of handshake packets are present and tcpdump reported zero kernel drops.

This package contains both closed-set model bundles and their `training.json` files from KappaNet's CIC commit `2e074208b7d8d88b127dcf4f405fba1fc23376e1`. Offline scoring uses Java CICFlowMeter at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901`. [CIC branch](https://github.com/Anthony0448/KappaNet/tree/2e074208b7d8d88b127dcf4f405fba1fc23376e1) · [Java extractor source](https://github.com/ahlashkari/CICFlowMeter/tree/98a5ebad0df579cc8b43eedd3421b3ae87699901)

For the report, start with the [archived capture](../../artifacts/generated-traffic/cic-flow/benign-http-smoke/capture.zip), [saved outputs](../../artifacts/evaluations/cic-smoke/results.zip), and [offline scoring instructions](../../docs/reproduce.md#frozen-cicids2017-models-on-archived-flows). The steps below cover a fresh paired-VM smoke run. See [notebook packaging from a clone](../../docs/notebook-packages.md) for the upload bundle.

## Kali VM

If Phase 3 SSH already works, skip this setup. Otherwise, start SSH. If `ssh.service` is missing, install `openssh-server` with `sudo apt install openssh-server` while Kali has package access.

```bash
sudo systemctl start ssh
ip -br -4 addr
python3 --version
```

## Ubuntu VM

Transfer `KappaNet_CIC_Smoke.zip` to Ubuntu's home directory. Use the UTM shared folder or, if Ubuntu already accepts SSH from the Mac, use the Mac transfer command below. Ubuntu needs `tcpdump`, `curl`, `python3`, `openssh-client`, and `unzip`. Install any missing packages while the VM has package access.

If Ubuntu does not already have key-based access to Kali, run the following on Ubuntu. Verify Kali's host key on first connection.

```bash
test -f ~/.ssh/id_ed25519.pub || ssh-keygen -t ed25519
ssh-copy-id anthony@192.168.64.6
```

Run on Ubuntu:

```bash
cd ~
unzip -n KappaNet_CIC_Smoke.zip
cd ~/KappaNet_CIC_Smoke
bash collect.sh anthony ~/cic-smoke-runs
```

Copy the `capture.zip` printed on the last line back to your Mac. It contains the bidirectional `traffic.pcap`, `capture.complete`, `capture.txt`, `tcpdump.log`, `kali_http.log`, and `http.log`. The script keeps failed attempts in their own directories for diagnosis. If the lab firewall blocks port 18080, check that Ubuntu can accept the connection from Kali on the private interface.

## File transfer

Use the UTM shared folder for both transfers. If Ubuntu already accepts SSH from the Mac, you can instead run the following on the Mac:

```bash
scp /path/to/KappaNet_CIC_Smoke.zip anthony@192.168.64.8:~/
```

To retrieve the capture over SSH, paste the `capture.zip` path printed by Ubuntu:

```bash
printf 'Paste the capture.zip path from Ubuntu and press Enter: '
read -r ubuntu_capture
scp "anthony@192.168.64.8:$ubuntu_capture" ~/Downloads/
```

## Score on Colab or x86-64 Linux

The linked Java extractor ships an x86-64 Linux jNetPcap library. The VM scripts run on ARM or x86-64. For offline extraction and scoring, use the supplied `CIC_Smoke.ipynb` in a standard x86-64 Colab CPU runtime, or use x86-64 Linux such as WSL on a Windows PC. In Colab, open the notebook, run the cells in order and upload the project ZIP first, then today's capture ZIP at the second prompt. The notebook downloads a results ZIP at the end.

On x86-64 Ubuntu or WSL, put both ZIPs in your current directory. The first setup needs internet access. If needed, install `uv` with its [official installer](https://docs.astral.sh/uv/getting-started/installation/), then open a new shell so `uv` is on PATH.

```bash
sudo apt install -y git curl maven libpcap-dev unzip
unzip -n KappaNet_CIC_Smoke.zip
run=$(mktemp -d "$PWD/cic_capture_XXXXXXXX")
unzip -q capture.zip -d "$run"
cd KappaNet_CIC_Smoke
bash setup_flowmeter.sh
bash score.sh "$run"
```

Each attempt creates a separate `scored_*` directory inside the capture directory. Look at `summary.json` for false-alarm counts out of the number of exported benign flows, and `predictions.csv` for both models' labels and BENIGN probabilities by flow. The directory also retains the original flow CSV, the model-ready `features.csv`, the extractor commit and its log. The adapter checks the exact 76-feature schema and passes missing numeric values through to the saved imputer. It uses the saved models' default decisions.

The smoke test checks feature export and inference for one known-benign session. Comparing feature values against the original CICIDS2017 extractor on matched reference flows is a separate check. The false-alarm counts apply to this capture.
