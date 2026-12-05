"""Extract receiver-timed windows, calibrate thresholds and evaluate by run."""
import argparse
import io
import re
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
import struct
import socket
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import average_precision_score, confusion_matrix
from sender import PROFILES

FEATURES = ["total", "peak", "peak_share", "active_seconds", "std_per_second"]


def extract(stream, session):
    markers, syns = [], []
    end = None
    header = stream.read(24)
    formats = {bytes.fromhex(m): (order, scale) for m, order, scale in [
        ("d4c3b2a1", "<", 1e6), ("a1b2c3d4", ">", 1e6),
        ("4d3cb2a1", "<", 1e9), ("a1b23c4d", ">", 1e9)]}
    order, scale = formats[header[:4]]
    if struct.unpack_from(order+"I", header, 20)[0] != 1:
        raise ValueError("Capture on the private Ethernet interface (classic Ethernet PCAP required)")
    while record := stream.read(16):
        sec, frac, size, original = struct.unpack(order+"4I", record)
        frame = stream.read(size)
        if len(frame) != size or size != original:
            raise ValueError("Truncated packet")
        if frame[12:14] != bytes.fromhex("0800"):
            continue
        ip = frame[14:]
        if ip[12:20] != socket.inet_aton("192.168.64.6")+socket.inet_aton("192.168.64.8"):
            continue
        segment = ip[(ip[0] & 15)*4:int.from_bytes(ip[2:4], "big")]
        port = int.from_bytes(segment[2:4], "big")
        t = sec + frac/scale
        if ip[9] == 6 and port == 8000 and segment[13] & 18 == 2:
            syns.append(t)
        if ip[9] == 17 and port == 18001:
            msg = segment[8:].decode()
            if msg == "K2,end":
                end = t
            else:
                prefix, index, profile, expected = msg.split(",")
                if prefix != "K2" or int(index) != len(markers) or profile not in PROFILES:
                    raise ValueError(f"Invalid marker in {session}")
                markers.append((t, profile, int(expected)))
    if not markers or end is None:
        raise ValueError(f"Incomplete session {session}")
    syns = np.array(syns)
    for i, (start, profile, expected) in enumerate(markers):
        following = markers[i + 1][0] if i + 1 < len(markers) else end
        if following - start < 10:
            raise ValueError(f"Overlapping windows in {session}")
        delta = syns[(syns >= start) & (syns < start + 10)] - start
        bins = np.bincount(delta.astype(int), minlength=10)
        total, peak = len(delta), int(max(bins))
        if total != expected:
            raise ValueError(f"{session} window {i}: expected {expected} SYNs, saw {total}; inspect PCAP for loss or retransmissions")
        yield dict(session=session, split=session.split("_")[0], window=i,
                   profile=profile, label=int(profile == "repeated_cluster"),
                   total=total, peak=peak, peak_share=peak / total if total else 0,
                   active_seconds=np.count_nonzero(bins), std_per_second=bins.std())


def evaluate(df, out):
    train = df[df.split == "train"]
    benign = train[train.label == 0]
    val = df[(df.split == "val") & (df.label == 0)]
    test = df[df.split == "test"].copy()
    iso = IsolationForest(random_state=42).fit(benign[FEATURES])
    scores = {"peak_rule": lambda x: x.peak.to_numpy(),
              "isolation_forest": lambda x: -iso.score_samples(x[FEATURES])}
    models = {"logistic": make_pipeline(StandardScaler(), LogisticRegression()),
              "random_forest": RandomForestClassifier(n_estimators=150, min_samples_leaf=2, random_state=42)}
    for name, model in models.items():
        model.fit(train[FEATURES], train.label)
        scores[name] = lambda x, m=model: m.predict_proba(x[FEATURES])[:, 1]
    results = []
    for name, score in scores.items():
        threshold = np.quantile(score(val), .95, method="higher")
        values = score(test)
        alerts = values > threshold
        tn, fp, fn, tp = confusion_matrix(test.label, alerts, labels=[0, 1]).ravel()
        short = test.profile == "short_cluster"
        results.append(dict(method=name, threshold=threshold, TP=tp, FN=fn, FP=fp, TN=tn,
                            recall=tp/(tp+fn), precision=tp/(tp+fp) if tp+fp else np.nan,
                            false_alarm_rate=fp/(fp+tn), average_precision=average_precision_score(test.label, values),
                            short_cluster_false_alarms=int(alerts[short].sum()), short_cluster_windows=int(short.sum())))
        test[name+"_score"] = values
        test[name+"_alert"] = alerts
    metrics = pd.DataFrame(results)
    print(metrics.to_string(index=False))
    metrics.to_csv(out/"metrics.csv", index=False)
    test.to_csv(out/"predictions.csv", index=False)
    grouped = []
    for column in ["session", "profile"]:
        for value, group in test.groupby(column):
            for method in scores:
                tn, fp, fn, tp = confusion_matrix(group.label, group[method+"_alert"], labels=[0, 1]).ravel()
                grouped.append(dict(group=column+"="+str(value), method=method,
                                    TP=int(tp), FN=int(fn), FP=int(fp), TN=int(tn)))
    pd.DataFrame(grouped).to_csv(out/"by_group.csv", index=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with zipfile.ZipFile(args.archive) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".pcap"))
        full = [f"{s}_{i}.pcap" for i,s in enumerate(["train"]*3+["val"]*2+["test"]*3)]
        smoke = names == ["smoke_0.pcap"]
        if not smoke and names != sorted(full):
            raise ValueError("Expected one complete Phase 2 collection archive")
        rows = []
        for n in names:
            if not re.search(rb"^0 packets dropped by kernel", z.read(n[:-5]+".log"), re.M):
                raise ValueError(f"Check packet drops for {n}")
            session = list(extract(io.BytesIO(z.read(n)), n[:-5]))
            for profile in PROFILES:
                if sum(x["profile"] == profile for x in session) != (1 if smoke else 3):
                    raise ValueError(f"Incomplete profile {profile} in {n}")
            rows.extend(session)
    df = pd.DataFrame(rows)
    args.output.mkdir(parents=True, exist_ok=False)
    df.to_csv(args.output/"windows.csv", index=False)
    print(df.groupby(["split","profile"]).size())
    if not smoke:
        evaluate(df, args.output)


if __name__ == "__main__":
    main()
