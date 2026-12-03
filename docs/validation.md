# Java extractor migration validation

The original Java source at commit `98a5ebad0df579cc8b43eedd3421b3ae87699901`
compiled successfully with the repository's Maven build adapter on macOS. The
actual upstream `FlowFeature` enum mapped to all 76 model feature names. The
Python namesake was removed from the lock, VM requirements and local environment.

Local regression suite: **115 passed, 2 skipped, 3 subtests passed**. Ruff,
Git whitespace checks and VM setup shell syntax passed. Both saved CICIDS model
prediction CLIs accepted a synthetic CSV with the actual upstream header schema;
this checks loading/schema handling, not accuracy. Adapter tests cover raw CSV
preservation, installation/output hashes, microsecond time labeling, missing
features, subprocess failures and rejection of the old extraction contract.

Native Java extraction tests were skipped: the bundled jNetPcap native library
requires Linux x86_64, unavailable on this Mac. Linux installation and a pilot
PCAP extraction remain required as described in [the Java guide](cicflowmeter.md).
No VM traffic, scientific dataset or new performance scores were generated.
Local tests remain intentionally ignored by Git.

---

# Historical supervised pivot validation

These results predate the migration to the original Java implementation. They
describe the removed Python extractor and do not validate Java native extraction.
See [current extractor setup and checks](cicflowmeter.md).

Local macOS / Python 3.13.5 validation: **84 tests and 3 subtests passed** (3.88 seconds). Ruff static checks and Git whitespace checks passed. Shell syntax and seven updated public CLI help checks passed.

Tests include a real loopback HTTP server, real offline tcpdump validation, pinned CICFlowMeter extraction of explicitly synthetic PCAP fixtures, manual journal/capture assembly, aligned window representations, temporal handshake/timing formulas, dropped-capture rejection, independent train/validation/test split rules, persisted configurable forests, validation-only scoring, prediction and PNG reports. SYN packet construction is mocked: no live SYN probe was emitted. Privileged capture process/SSH legacy tests use fakes, not VMs.

No VM was started, configured, or accessed. Ubuntu 26.04.1 installation/wheel compatibility, live clock probes between VMs, SYN-only service behavior, root capture installation and full manual experiment execution require the user's VM validation. Run setup and `scripts/environment_check.py` inside each VM, then follow the root README manual smoke workflow. No scientific captures, models or scores were fabricated.

The historical experiment report is unchanged. The separate original results archive and source code were not supplied. The historical Python extractor tests covered its IP/count quirks; those observations do not describe the current Java extraction contract. Additional classes and CICIDS2017 comparison remain deferred.
