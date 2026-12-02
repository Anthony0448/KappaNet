# Supervised pivot validation

Local macOS / Python 3.13.5 validation: **84 tests and 3 subtests passed** (3.88 seconds). Ruff static checks and Git whitespace checks passed. Shell syntax and seven updated public CLI help checks passed.

Tests include a real loopback HTTP server, real offline tcpdump validation, pinned CICFlowMeter extraction of explicitly synthetic PCAP fixtures, manual journal/capture assembly, aligned window representations, temporal handshake/timing formulas, dropped-capture rejection, independent train/validation/test split rules, persisted configurable forests, validation-only scoring, prediction and PNG reports. SYN packet construction is mocked: no live SYN probe was emitted. Privileged capture process/SSH legacy tests use fakes, not VMs.

No VM was started, configured, or accessed. Ubuntu 26.04.1 installation/wheel compatibility, live clock probes between VMs, SYN-only service behavior, root capture installation and full manual experiment execution require the user's VM validation. Run setup and `scripts/environment_check.py` inside each VM, then follow the root README manual smoke workflow. No scientific captures, models or scores were fabricated.

The historical experiment report is unchanged. The separate original results archive and source code were not supplied. Upstream CICFlowMeter 0.4.0 IP/count quirks are documented in methodology and verified with synthetic fixtures. Additional classes and CICIDS2017 comparison remain deferred.
