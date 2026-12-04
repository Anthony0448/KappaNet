# Generated lab traffic

These six original archive files contain 31 PCAPs from the controlled Kali and Ubuntu VM lab. All packet endpoints in the reviewed archives are the two private lab VMs. The workload consists of benign HTTP requests. Positive labels in the window experiments describe scheduled timing patterns.

| Experiment | Stage | Archive | PCAPs |
|---|---|---|---:|
| Local windows, Phase 1 | Baseline | [captures.zip](local-windows/phase-01/baseline/captures.zip) | 4 |
| Local windows, Phase 2 | Development | [captures_phase2.zip](local-windows/phase-02/development/captures_phase2.zip) | 8 |
| Local windows, Phase 3 | Development | [captures_phase3.zip](local-windows/phase-03/development/captures_phase3.zip) | 8 |
| Local windows, Phase 3 | Challenge | [captures_phase3.zip](local-windows/phase-03/challenge/captures_phase3.zip) | 5 |
| Local windows, Phase 4 | Challenge | [captures_phase4.zip](local-windows/phase-04/challenge/captures_phase4.zip) | 5 |
| CIC flows | Benign HTTP smoke | [capture.zip](cic-flow/benign-http-smoke/capture.zip) | 1 |

The archives are preserved byte for byte, with each run's supplied logs and schedule information. See [manifest.json](manifest.json) for SHA-256 checksums and packet counts. Keep the original archives intact when replaying them, since some analyzers verify the archive hash or expect specific member names.

The Phase 4 challenge ZIP is also the input to the [native CIC pilot](../../docs/phase4_native_pilot.md). The raw Phase 4 development archive and the separate Phase 3 confirmation run were unavailable for this upload. This collection contains no public CICIDS2017 dataset, trained model weights, or duplicate result exports. See the [completed experiment report](../../KappaNet_Experiment_Report.md) for results and limitations.
