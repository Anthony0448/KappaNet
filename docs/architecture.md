# Manual supervised architecture

VM1 emits bounded traffic and an operation journal. VM2 serves HTTP and records both directions with tcpdump on the detected lab interface. The user copies immutable PCAP, capture JSON/log and journal to an offline machine. No SSH controller is required.

`lab.windows` pairs artifacts, checks provenance, selects complete ten-second windows and filters journal-matched tuples. Existing Scapy offline readers/writers partition the selected packets. The pinned original Java ahlashkari/CICFlowMeter extracts window-bounded flows, which are aggregated into CIC-only records. Packet-derived temporal records use the same windows; combined records join the two by observation identity. All three datasets share labels, exclusions and experiment-level splits.

The shared `lab.learning` pipeline fits Random Forest and imputation, persists ordered feature schema, dataset hash, independent train/validation/test runs and hyperparameters, and produces offline reports/predictions. Historical flow-level paths and controller are separate; neither is a prerequisite for manual window classification. Artifacts and models remain ignored by Git.

See [Java extraction](cicflowmeter.md) for build/platform requirements and direct flow inputs to the saved CICIDS2017 classifiers. Window aggregates remain a different model schema.
