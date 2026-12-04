"""Lab workload mappings; reference categories do not imply original-tool parity."""

LABELS = {
    "benign": "BENIGN",
    "port_scan": "PortScan",
    "ssh_guess": "SSH-Patator",
    "ftp_guess": "FTP-Patator",
    "web_guess": "Web Attack - Brute Force",
    "xss_probe": "Web Attack - XSS",
    "slow_headers": "DoS slowloris",
    "slow_body": "DoS Slowhttptest",
    "hulk": "DoS Hulk",
    "goldeneye": "DoS GoldenEye",
}
ATTACKS = tuple(k for k in LABELS if k != "benign")
PORTS = [8000, 2222, 2121, *range(8001, 8006)]
HTTP_ATTACKS = {"web_guess", "xss_probe", "slow_headers", "slow_body", "hulk", "goldeneye"}
