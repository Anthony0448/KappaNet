# Held-out pilot results

| Method | Burst windows detected | Ordinary windows flagged | Calibration false alarms |
|---|---:|---:|---:|
| SYN-count rule | 0/24 (0.0%) | 0/60 (0.0%) | 0.0% |
| Peak-per-second rule | 24/24 (100.0%) | 0/60 (0.0%) | 0.0% |
| Isolation Forest | 0/24 (0.0%) | 0/60 (0.0%) | 0.0% |

| Held-out session | Total SYNs per 10 s (range) | Busiest second (range) |
|---|---:|---:|
| ordinary_test | 8–20 | 1–3 |
| burst_test | 8–20 | 8–12 |

All thresholds used a benign calibration target of 5%. Tied scores can yield different observed rates.
These rates describe the held-out two-VM workloads.

![Alert timeline](timeline.png)
