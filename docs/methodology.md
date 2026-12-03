# Supervised window methodology

The historical report remains unchanged; its count, timing and Isolation Forest outcomes are a different task involving completed HTTP connections. No unsupervised optimization is performed.

Manual journals are paired by experiment ID/scenario with completed capture metadata. Endpoint identity, actual UTC interval and PCAP hashes are checked. HTTP clock probes estimate victim-minus-generator offset and half-RTT uncertainty; journal times are mapped to victim time, never extracted feature values. Unknown or positive dropped-packet counts reject assembly. Guest isolation checks require manual host/hypervisor confirmation.

Primary observations are complete nonoverlapping ten-second intervals anchored after scenario start plus a 1.25-second quiet boundary and clock uncertainty, rounded up to a second. Partial, empty and mixed/ambiguous windows are excluded equally from all representations. Each packet must match an observed successful journal operation tuple (either direction), from its start minus uncertainty to its end plus two seconds plus uncertainty for TCP teardown. This bounded tail allowance is a labeling assumption, not proof that unrelated traffic sharing the tuple is malicious. Concurrent unrelated traffic must not be generated; tuple reuse creating multiple candidate operations excludes a window.

Offline Scapy readers/writers partition already captured traffic; tcpdump remains the recording tool. CICFlowMeter processes each window independently. Cross-boundary flows become bounded fragments: their statistics do not describe complete session flows. Each numerical CIC field is aggregated by sum/mean/std/min/max plus flow count; undefined std is missing. Raw window CSVs are retained. No flow or window duplication across representations is used as independent evidence.

Extraction uses the original Java ahlashkari/CICFlowMeter at the commit pinned in
[the extractor guide](cicflowmeter.md). Raw Java CSVs and provenance are retained;
explicit aliases map its 76 numerical feature headers to the trained CICIDS schema.
Numerical measurements stay in upstream units, including microseconds for duration
and IAT. The flow labeler converts duration only for journal time comparisons.
Java IP fields are paired normally with ports; the removed Python implementation's
IP workaround is no longer applied. Historical Python-derived outputs are a
separate extraction contract and must not be mixed with Java outputs. Matching
headers do not establish numerical equivalence to the CICIDS2017 release.

Temporal SYN total counts retransmissions; connection count is unique observed source/destination port tuples within the VM pair. Peak counts use aligned one-second bins within each window. IAT mean/std use all selected packets in timestamp order, population std. Completion ratio counts tuples with observed SYN, SYN-ACK and subsequent forward ACK without SYN/RST within that window. Cross-boundary handshakes are incomplete observations. SYN-to-ACK ratio uses forward SYN packets divided by unique observed SYN-ACK tuples. RST frequency is RST packets/all packets. Direction ratio is forward/backward packets. Peak-to-average uses maximum one-second all-packet count divided by packets/10. Zero denominators return zero; missing evidence is not proof of failed applications.

CIC-only, temporal-only and combined classifiers use identical observation IDs and splits. Whole experiment runs and distinct traffic seeds are held out: at least six runs/class, three training, one validation, two final test. Additional runs join training. Validation is reserved for configuration selection; no automatic tuning uses final test data. CLI rate is an upper bound; seeds choose reproducible effective pacing conditions. Collect explicit varied benign profiles and parameter ranges; held-out seed variation alone does not establish generalization to new application families.

Median imputation is trained only on training rows. Random Forest defaults to 200 trees with balanced weights and fixed seed; configuration is saved. Numerical allowlists exclude IDs, labels, profiles, seeds, raw addresses, ports and timestamps. Distinct-port behavior remains predictive; raw destination-port ablation is unnecessary because raw ports are excluded entirely. Feature importance may still reveal scenario-specific shortcuts such as fixed packet shape, virtual NIC effects or payload size. Report train/validation/test counts, class distributions, capture drops and exclusions. Flow-weighted/window-weighted metrics are not independent-session confidence intervals.

Additional classes, models and CICIDS2017 cross-domain comparison require later VM validation and explicit semantic compatibility checks; SYN_BURST is not automatically a SYN flood or a CICIDS2017 attack category.
