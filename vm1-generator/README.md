# VM1 generator

Copy the full source tree, not only this folder. Follow `../README.md` for installation and network isolation. From this folder run `./setup.sh --install`, then after isolating and updating root config `./setup.sh --configure`.

Activate `source ../.venv/bin/activate`. Start capture manually on VM2 first. Run `python3 traffic_generator.py benign --experiment-id run_001 --seed 101 --profile mixed`. Scanning uses `port_scan`; SYN-only uses `sudo ../.venv/bin/python traffic_generator.py syn_burst --experiment-id syn_001 --seed 301`. No SSH is required. All runs require explicit unique IDs; use globally distinct seeds.

Transfer `../data/manifests/<id>.traffic.json` to the offline dataset folder. See the root README for full limits and repeat-run requirements. Configuration defaults resolve to `../config.yaml`.
