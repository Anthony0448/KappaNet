# Automated mixed-traffic capture

Run on **two disposable Ubuntu 24.04 or 26.04 VMs**, ARM64 or x86_64. Both must
use the same isolated host-only IPv4 network, a private /24 to /30 subnet, and
no routed/NAT interfaces or forwarding during capture. The host must not route
this network outward. Guest checks cannot establish host/hypervisor isolation.
Use a trusted two-VM network: discovery and control are not designed to authenticate
hostile LAN participants. No other lab instances should be running on that subnet.

From the repository root:

```bash
# Receiver VM
./vm2-victim/run_lab.sh

# Generator VM (either role may start first)
./vm1-generator/run_lab.sh
```

First startup installs missing Python/system dependencies and asks for sudo when
needed. Temporary internet is needed for installation; disconnect the NAT adapter
afterward. The launcher waits for isolated networking. Receiver startup installs
a root-owned, bounded capture helper and its shared network validator; sudo authorization may be refreshed after
pairing. This is the only privileged runtime component. No passwordless sudo rule
is installed. VM provisioning, host-only adapter selection, firewall permission
for the lab ports, and disabling host/guest forwarding are prerequisites.

Both VMs need an assigned private IPv4 address. UDP broadcast on port 18002 finds
the opposite role; TCP 18003 coordinates an exclusive campaign. Multiple candidates
are rejected. Discovery waits up to five minutes. `--interface <name>` selects the
lab interface, but other adapters with assigned global-scope addresses must still
be disconnected. Do not open these ports to other
networks. No peer IP, SSH key, system SSH change, or real OS user account is needed.

### UTM Apple virtualization: host-only compatibility

Both VMs may keep their automatically assigned host-only IPv4 addresses and
private IPv6 unique-local addresses (`fc00::/7`). UTM can advertise a DHCP default
route whose gateway is the guest's own IPv4 address, for example
`default via 192.168.160.2 dev enp0s1` on the VM at `192.168.160.2`.
The launcher and privileged helper share a validator which accepts this exact
self-pointing IPv4 DHCP default on the selected interface. The route must not
point to the other VM, your Mac, or another gateway. Other default/gateway routes,
public addresses, unrelated addressed interfaces, forwarding, and routed peers
remain rejected. Rejections include the offending address or route.

Do not delete that self-pointing route, disable lab IPv6, or edit Ubuntu network
profiles just to satisfy these scripts. Keep both VMs set to **Host Only** in UTM;
this exception does not prove host/hypervisor isolation and does not make Shared
Network or NAT acceptable during collection. The scripts only inspect networking;
they never change it.

After updating both checkouts, stop any old launchers with Ctrl+C and rerun the
same commands above. Receiver startup installs the updated root-owned validator
alongside the capture helper automatically. No additional flags are required.

## What runs

The receiver starts HTTP on 8000, virtual SSH authentication on 2222, and virtual
FTP authentication on 2121, bound to its lab address. SSH supports only a fixed
harmless response handler; FTP data-channel commands are disabled. Virtual account
credentials and the SSH host key are generated per campaign. System SSH and OS
accounts are left alone. Journals and service outcome logs do not store passwords;
raw FTP captures naturally contain disposable lab credentials. Do not substitute
real credentials or private files.

The default twenty-two segments each last about sixty seconds, with five-second
gaps: two episodes per category below, plus four benign-only segments, shuffled
using the recorded seed. No new command-line flags are required. Existing
`--seed`, `--segments`, and `--interface` options remain available. Short campaigns
select a shuffled subset and cannot establish full category coverage. Omitting
`--seed` records a fresh random seed; specifying it reproduces the intended plan.

| Generated scenario | Model reference category | Receiver evidence |
|---|---|---|
| TCP-connect scan | PortScan | Captured open/closed-port connections |
| SSH password guessing | SSH-Patator | Rejected virtual-account authentication |
| FTP password guessing | FTP-Patator | Rejected virtual-account authentication |
| Web password guessing | Web Attack - Brute Force | Rejected `/login` requests |
| Harmless reflection probes | Web Attack - XSS | Marker reflected by `/reflect`; browser execution untested |
| Incomplete HTTP headers | DoS slowloris | Partial-header connection lifetime |
| Incomplete HTTP bodies | DoS Slowhttptest | Partial-body connection lifetime |
| Randomized fresh-connection HTTP | DoS Hulk | Random queries/headers and cache bypass |
| Persistent cache-bypass HTTP | DoS GoldenEye | Multiple requests on the same connection |

Bot and DDoS remain unsupported. These are this repository's bounded workload
implementations, not the original named tools or exact CICIDS2017 reproductions.
The reference mapping describes attempted behavior; rejection or service resilience
does not erase an attempt, and emitted requests do not establish successful denial
of service or exploitation.

Background traffic starts roughly two operations/second: 60% ordinary HTTP and 10%
each SSH login, FTP login, successful web login and benign HTTP keep-alive, in
expectation. It retains BENIGN labels during attack episodes. Keep-alive alone is
therefore not a reliable class shortcut. Four slots are reserved for benign work,
with two separate attack slots. Each connection belongs to only one scenario;
keep-alive connections carry multiple requests of that same category.

Episodes start between seconds 15 and 40 and last at most ten seconds. Most attack
streams start at most two operations/second. Slow-header/body episodes hold at
most two connections for up to eight seconds. Hulk and GoldenEye share a maximum
of forty requests per episode at four requests/second across both attack slots.
Hulk opens fresh connections; GoldenEye reuses up to two persistent connections.
All sockets close before teardown; no new benign operation starts after second 55.
Scans target only 8000, 2222, 2121 and 8001–8005.

Actual counts, ephemeral ports, credentials and packet timing vary. Journals record
scenario IDs, reference categories, request counts and transport outcomes; HTTP
service logs include source tuples, login/reflection results, keep-alive/cache
behavior and incomplete-request events. HTTP client response observations and
server request timing are retained separately from the model feature input.

## Outputs and interruption

The receiver prints `data/mixed/<campaign>.zip`. The bundle contains:

- Bidirectional PCAPs, tcpdump statistics and service outcome logs.
- Generator journals with operation IDs, intended labels, actual tuples, outcome
  and timestamps; per-segment clock offset/uncertainty estimates.
- A versioned manifest, seed/plan, segment boundaries, source revision/dirty status,
  receiver environment and a SHA-256 inventory.

Control/discovery ports are excluded from the experiment PCAP. The generator also
retains its schedule and completed journals under the matching local campaign ID.
The privileged capture originals remain under `/var/lib/kappanet/mixed/<campaign>`.
Capture is bounded to 70 seconds and 32 MB per segment, at most 24 segments and a
30-minute supervisor lifetime. Unknown/positive drops reject a segment. Peer loss,
errors, limits and interruption preserve an incomplete receiver bundle and stop
capture. Partial runs are not resumed or accepted for model evaluation. Do not
rename a partial manifest to complete.

These artifacts stay ignored under `data/`; share the ZIP explicitly. The launchers
do not automatically publish, commit, or upload captures.

## Later feature extraction and scoring

Transfer the bundle to a Linux x86_64 machine with the original Java extractor
installed using [the Java guide](cicflowmeter.md). Unpack into a fresh directory,
then run:

```bash
.venv/bin/python processing/build_vm_flow_dataset.py \
  --campaign data/unpacked_campaign --output data/mixed_flows
.venv/bin/python ml/evaluate_vm.py \
  --data data/mixed_flows --output results/mixed_evaluation
```

The builder checks the complete manifest, hashes, capture drops, scoped operation
journals and ordered numerical features. Each flow must match exactly one operation
by bidirectional tuple and clock-corrected interval. Unmatched/ambiguous flows are
quarantined; no predictions are used as labels. Labels remain outside model input.
The evaluator requires benign plus at least one supported attack category and uses
both frozen models on identical accepted rows. Existing manual BENIGN/PortScan
inputs remain supported. No model is retrained or threshold selected automatically.

Segments from a campaign are correlated. Collect multiple independent campaigns
and report actual category/run counts, exclusions and performance; do not count
segments as independent sessions. Feature-name mapping still does not certify
numerical parity with the original CICIDS2017 export.

## Verification boundary

Local tests exercise discovery rules with simulated sockets, deterministic plans,
control disconnects, mixed-flow labeling, shared flood budgets, HTTP reflection,
login failures, keep-alive reuse, slow-request evidence and real SSH/FTP logins on loopback. They
send no VM traffic. Full broadcast pairing, sudo/tcpdump supervision, installation
and bundle-to-Java replay **still require validation on two actual Ubuntu VMs**.
Start with one segment, inspect drops/journals, and only then collect full campaigns.
