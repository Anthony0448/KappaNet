# Historical baseline

The original `../KappaNet_Experiment_Report_1.md` is preserved unchanged. It reports 24/24 bursts detected and 0/60 false alarms for the timing rule; total-count rule and Isolation Forest detected 0/24 with 0/60 false alarms. Source code, model and raw result archive were not supplied here. No reproduction or optimization is claimed.

That workload used completed HTTP connections, whereas the new SYN_BURST emits bounded SYN-only probes. Results are different tasks and cannot be directly ranked. Existing `src/KappaNet` and optional controller code remain historical/reusable components.
