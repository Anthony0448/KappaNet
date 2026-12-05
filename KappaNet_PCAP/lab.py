"""Experiment constants shared by the recorder, sender and validator."""
from pathlib import Path

SENDER = "192.168.64.6"
RECEIVER = "192.168.64.8"
PORT = 8000
SESSIONS = {
    # split, label, seed, blocks, windows per block
    "smoke": ("demo", "benign", 7, 1, 2),
    "ordinary_train": ("train", "benign", 171, 1, 60),
    "ordinary_val": ("val", "benign", 172, 1, 60),
    "ordinary_test": ("test", "benign", 173, 1, 60),
    "burst_test": ("test", "attack", 174, 3, 8),
    "live_demo": ("demo", "attack", 175, 1, 4),
}

def session_paths(root, session):
    folder = Path(root) / session
    return folder / "windows.csv", folder / "windows.status.json", folder / "schedule.json"
