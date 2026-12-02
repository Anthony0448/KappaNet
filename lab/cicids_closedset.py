"""Fixed-cohort, class-covered splits of exact feature groups, not network sessions."""

from __future__ import annotations

import numpy as np
import pandas as pd


def assign(meta: pd.DataFrame, seed: int, minimum: int) -> tuple:
    if type(minimum) is not int or minimum < 7:
        raise ValueError("Minimum class size must be at least 7 for three nonempty partitions")
    valid = meta[meta.valid]
    counts = valid.groupby("hash", sort=False).label.nunique()
    conflicts = set(counts[counts > 1].index)
    conflicting = meta.hash.isin(conflicts)
    cohort = valid[~valid.hash.isin(conflicts)].copy()
    cohort["multiplicity"] = cohort.groupby("hash")["hash"].transform("size")
    duplicate = cohort.hash.duplicated(keep="first")
    duplicates = dict(total=int(duplicate.sum()))
    cohort = cohort[~duplicate].copy()
    counts = cohort.label.value_counts().to_dict()
    excluded = {label: int(n) for label, n in counts.items() if n < minimum}
    eligible = {label: int(n) for label, n in counts.items() if n >= minimum}
    if "BENIGN" not in eligible or len(eligible) < 2:
        raise ValueError("Closed-set cohort needs BENIGN and at least one eligible attack class")
    cohort = cohort[cohort.label.isin(eligible)].copy()
    rng = np.random.default_rng(seed)
    assignments = []
    for label, group in cohort.groupby("label", sort=True):
        group = group.sort_values("hash").copy()
        order = rng.permutation(len(group))
        ntrain = int(np.floor(0.7 * len(group)))
        nval = int(np.floor(0.15 * len(group)))
        split = np.full(len(group), "test", dtype=object)
        split[order[:ntrain]] = "train"
        split[order[ntrain : ntrain + nval]] = "validation"
        group["partition"] = split
        assignments.append(group)
    result = pd.concat(assignments).sort_index()
    assert_disjoint(result)
    audit = dict(
        min_class_size=minimum,
        eligible_classes=eligible,
        excluded_classes=excluded,
        fractions=dict(train=0.7, validation=0.15, test=0.15),
        full_cohort_distribution=result.groupby(["partition", "label"])
        .size()
        .unstack(fill_value=0)
        .to_dict("index"),
    )
    return result, conflicting, duplicates, audit


def assert_disjoint(rows: pd.DataFrame) -> None:
    if rows.hash.duplicated().any():
        raise ValueError("Duplicate feature fingerprint in closed-set assignments")
    classes = set(rows.label)
    for split in ("train", "validation", "test"):
        if set(rows.loc[rows.partition == split, "label"]) != classes:
            raise ValueError("Closed-set partition lacks class coverage")
