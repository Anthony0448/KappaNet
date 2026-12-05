"""Deterministic Phase 4 schedules, packaged with every capture."""
import argparse
import json
import random
from pathlib import Path

KALI = "192.168.64.6"
UBUNTU = "192.168.64.8"
HTTP_PORT = 8000
MARKER_PORT = 18001
WINDOW_NS = 10_000_000_000
CADENCE = 10.5
VOLUMES = (6, 10, 18, 24)
PROFILES = ("steady", "irregular", "short_cluster", "benign_multiple", "repeated_cluster")
LAYOUTS = {
    "smoke": ("smoke",),
    "development": ("train",) * 3 + ("val",) * 2 + ("test",) * 3,
    "challenge": ("challenge",) * 5,
}
FIRST_SEED = {"smoke": 40301, "development": 40401, "challenge": 40501}
PROTOCOL = "kappanet-phase4-v2"
MARKER_ATTEMPTS = 3
MARKER_ACK_TIMEOUT = 0.15
ROLE = {"src": KALI, "dst": UBUNTU, "http": HTTP_PORT, "marker": MARKER_PORT}


def spread(count, start, width, rng):
    # Stratification keeps each fresh HTTP connection far enough from its neighbors.
    return [start + width * (i + rng.uniform(0.25, 0.75)) / count for i in range(count)]


def template(profile, rng, challenge):
    if profile == "short_cluster":
        return {"start": rng.uniform(2.5, 4.2), "width": rng.uniform(0.60, 0.95)}
    if profile not in {"benign_multiple", "repeated_cluster"}:
        return {}
    count = rng.choice((2, 3))
    start = rng.uniform(0.45, 1.45)
    if challenge:
        spacing = rng.uniform(2.05, 2.50)
        width = rng.uniform(0.88, 1.22)
    else:
        spacing = rng.uniform(2.65, 3.10)
        width = rng.uniform(0.58, 0.90)
    if profile == "repeated_cluster":
        gaps = [spacing + rng.uniform(-0.18, 0.18) for _ in range(count - 1)]
        widths = [width * rng.uniform(0.85, 1.15) for _ in range(count)]
    else:
        # Both profiles can have two or three groups and similar start-to-end spans.
        uneven = rng.uniform(0.16, 0.50)
        gaps = [spacing * (1 + (-1) ** i * uneven) for i in range(count - 1)]
        if count == 2:
            gaps = [spacing + rng.uniform(-0.23, 0.23)]
        if rng.random() < 0.5:
            gaps.reverse()
        widths = [width * rng.uniform(0.88, 1.55) for _ in range(count)]
        rng.shuffle(widths)
    starts = [start]
    for gap in gaps:
        starts.append(starts[-1] + gap)
    return {"starts": starts, "widths": widths}


def offsets(profile, volume, params, rng):
    if profile == "steady":
        return [0.35 + i * 8.9 / volume for i in range(volume)]
    if profile == "irregular":
        return [0.35 + 8.9 * (i + rng.random()) / volume for i in range(volume)]
    if profile == "short_cluster":
        inside = volume // 2
        outside = volume - inside
        start, width = params["start"], params["width"]
        return (spread(outside // 2, 0.35, start - 0.70, rng)
                + spread(inside, start, width, rng)
                + spread(outside - outside // 2, start + width + 0.35,
                         9.40 - start - width - 0.35, rng))
    starts, widths = params["starts"], params["widths"]
    count = len(starts)
    return [t for i, (start, width) in enumerate(zip(starts, widths))
            for t in spread(volume // count + (i < volume % count), start, width, rng)]


def schedule(stage, index):
    split = LAYOUTS[stage][index]
    seed = FIRST_SEED[stage] + index
    rng = random.Random(seed)
    templates = {profile: template(profile, rng, stage == "challenge") for profile in PROFILES}
    pairs = [(p, v) for p in PROFILES for v in VOLUMES] + [("idle", 0)] * 4
    if stage == "smoke":
        pairs = list(zip(PROFILES, (6, 10, 18, 24, 6))) + [("idle", 0)]
    rng.shuffle(pairs)
    windows = []
    for i, (profile, volume) in enumerate(pairs):
        params = templates.get(profile, {})
        times = [] if profile == "idle" else offsets(profile, volume, params, rng)
        times = [round(t, 6) for t in times]
        if len(times) != volume or times != sorted(set(times)) or any(not 0.2 <= t <= 9.5 for t in times):
            raise ValueError(f"Invalid offsets for {stage} {index} {profile} {volume}")
        windows.append({"window": i, "profile": profile, "volume": volume, "offsets": times,
                        "template_id": f"{seed}:{profile}", "template": params})
    return {"protocol": PROTOCOL, "stage": stage, "split": split, "session": f"{split}_{index}",
            "seed": seed, "window_ns": WINDOW_NS, "cadence": CADENCE, "endpoints": ROLE,
            "marker_attempts": MARKER_ATTEMPTS, "marker_ack_timeout": MARKER_ACK_TIMEOUT,
            "windows": windows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=LAYOUTS)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    for index in range(len(LAYOUTS[args.stage])):
        planned = schedule(args.stage, index)
        path = args.directory / (planned["session"] + ".schedule.json")
        with path.open("x") as stream:
            json.dump(planned, stream, indent=2)
        print(planned["session"])


if __name__ == "__main__":
    main()
