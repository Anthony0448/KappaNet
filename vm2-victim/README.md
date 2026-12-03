# VM2 service and packet collector

Copy the full source tree. Run `./setup.sh --install` while temporary installation internet exists. Follow root README for manual isolation and static addresses, update root config, and run `./setup.sh --configure` to install its immutable capture snapshot.

Run `./start_services.sh`, then `./capture.sh start benign run_001`. Generate matching traffic manually on VM1. Finish with `./capture.sh stop`. Use `port_scan` or `syn_burst` with matching unique IDs for other classes. `./capture.sh status` reports state. Stop service with `./stop_services.sh`.

Manual capture prompts for sudo to the installed bounded helper; no SSH or passwordless sudo rule is required. Data are in `/var/lib/kappanet/captures/`: copy PCAPs to offline `data/pcaps/` and capture JSON/logs to `data/manifests/`. Also import generator journals before building datasets. Never copy active recordings. Review numerical dropped-packet counts; missing/positive drops reject dataset assembly.

Feature extraction uses the [original Java CICFlowMeter](../docs/cicflowmeter.md), installed separately on Linux x86_64; capture itself does not require Java.
