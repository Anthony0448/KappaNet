# KappaNet

[**Read the CS 171 report**](docs/KappaNet_Report.pdf) · [Evidence by report section](artifacts/evaluations/README.md) · [Offline replay instructions](docs/reproduce.md)

KappaNet studies what transfers from benchmark data to lab traffic. One track classifies individual bidirectional flows with frozen Random Forests trained on CICIDS2017. The other scores ten-second windows for repeated TCP connection clusters in benign HTTP traffic.

| Report finding | Supporting evidence |
| --- | --- |
| The CICIDS2017 closed-set benchmark and the day-held-out benchmark answer different questions about generalization. | [Closed-set results](docs/cicids_closedset_results.md) and [day-held-out results](docs/cicids_results.md) |
| In one mixed VM campaign, the frozen binary model detected 3 of 456 attack-labeled flow rows. The replay reproduced all 4,708 binary decisions. | [Mixed-campaign evaluation](artifacts/evaluations/README.md#mixed-vm-campaign) |
| On the independent Phase 4 timing challenge, the cluster rule and cluster-only logistic regression each detected 1 of 10 low-volume positives and each raised 0 false alarms across 100 benign windows. | [Phase 4 results and frozen thresholds](KappaNet_Experiment_Report.md#15-phase-4-experiment--volume-balance-and-cluster-features) |
| On five benign HTTP captures, the frozen binary model flagged 2 of 2,893 flow rows across 2 of 1,450 connections. The multiclass model flagged 1 row in 1 connection. | [Native CICFlowMeter replay](docs/phase4_native_pilot.md) |

## Project guides

- **Timing windows:** [Phase 1](KappaNet_PCAP/README.md), [Phase 2](KappaNet_Phase2/GUIDE.md), [Phase 3](KappaNet_Phase3/GUIDE.md), [Phase 4](experiments/local_windows/phase4/GUIDE.md), and the [cumulative experiment log](KappaNet_Experiment_Report.md).
- **Flow classification:** [CIC training and prediction](docs/cic-workflow.md), [Java extractor](docs/cicflowmeter.md), and [benign HTTP smoke test](experiments/cic_smoke/README.md).
- **Inputs:** [Original benign lab captures and checksums](artifacts/generated-traffic/README.md). Public CICIDS2017 training data are available from the dataset publisher linked in the [benchmark guide](docs/cicids.md).
