# Evidence for the CS 171 report

The [submitted report](../../docs/KappaNet_Report.pdf) is the starting point. Its references [7]–[9] identify the benchmark, lab captures, and external evaluation. The [checksum manifest](sha256.json) records the exact files in this evidence collection. The [replay guide](../../docs/reproduce.md) uses the frozen models and archived inputs.

| Report section | Evidence |
| --- | --- |
| 2–3 and 5a, CICIDS2017 flow classification | [Closed-set results and split design](../../docs/cicids_closedset_results.md), [day-held-out results](../../docs/cicids_results.md), [binary training manifest](../../models/cicids_closedset_binary/training.json), and [multiclass training manifest](../../models/cicids_closedset_multiclass/training.json). |
| 3 and 5b, mixed VM evaluation | [Archived scoring inputs and results](mixed/results.zip), [frozen binary metrics](mixed/binary-score-replay/metrics.json), and [per-flow scores](mixed/binary-score-replay/attack_scores.csv). |
| 4, timing windows | [Phase 1 saved metrics](../../KappaNet_PCAP/Colab/KappaNet_results/results/metrics.json), [Phase 2 results](local-windows/phase-02/results.zip), [Phase 3 development metrics](../../KappaNet_Phase3/KappaNet_phase3_development_results/metrics.csv), [Phase 3 challenge exports](../../Phase%203%20challenge/KappaNet_phase3_challenge_results/), [Phase 4 development and frozen bundle](local-windows/phase-04/development.zip), and [Phase 4 challenge outputs](local-windows/phase-04/challenge.zip). |
| 5b and 6, benign flow transfer | [Smoke-test results](cic-smoke/results.zip), [native Phase 4 comparison](cic-phase4/native-comparison.zip), [Mac reference](cic-phase4/mac/), and [false alarms by session, profile, and volume](cic-phase4/false-alarms.csv). |

Each available original benign PCAP archive appears once in the [capture index](../generated-traffic/README.md). Phase 3 challenge replay uses the [original development bundle](local-windows/phase-03/frozen-bundle.joblib). The Phase 4 development export includes its original bundle and the capture hash. The raw Phase 4 development capture and the independent Phase 3 confirmation result remain unavailable.

## Mixed VM campaign

This evidence derives from the partner's recorded mixed campaign (report reference [8]) and its subsequent offline evaluation (reference [9]). The [archived source evaluation](https://github.com/Anthony0448/KappaNet/blob/3fc87ad3ef8eb18132d75d2177e7228679b639eb/artifacts/evaluations/mixed/results.zip) stored the original evaluation ZIP with SHA-256 `a41c8259d938e2af22c368678cb1f679fcd47ba6696c295d9787ed063ed93cf4`. The ZIP here retains the exact scored feature table, predictions, manifests, aggregate metrics, and extractor fixture summaries. The exact feature table has SHA-256 `cead677aec18b78f4f11bbd7c2ab6b231505e2468575045b974d7fab6e6cc792`.

Across 22 segments in one campaign, 4,708 of 4,715 exported flow rows were scored. Of 456 attack-labeled rows, the binary classifier detected 3 and missed 453. It flagged 203 of 4,252 benign rows. The binary score replay matched every saved decision and yielded average precision of 0.0883 and ROC-AUC of 0.4863. Counts and metrics refer to flow rows within this single correlated campaign. The extractor fixture checks and benign native replay cover their tested inputs. Numerical parity with the original CICIDS2017 training export remains open.
