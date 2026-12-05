"""Phase 3 comparable baselines and explicit temporal cluster features."""
import numpy as np

SECOND = 10**9
BASE = ["total", "peak", "peak_share", "active_seconds", "std_per_second"]
EXPANDED = BASE + ["mean_gap", "std_gap", "longest_gap", "rolling_peak", "rolling_share"]
CLUSTER = [
    "cluster_count", "multi_cluster_count", "clustered_share", "largest_cluster_share",
    "cluster_size_cv", "mean_cluster_duration", "max_cluster_duration", "mean_start_spacing",
    "start_spacing_cv", "spacing_cv_defined",
]
DIAGNOSTICS = ["mean_cluster_size", "cluster_rule_score"]
CANDIDATE_GAPS_NS = (250_000_000, 450_000_000, 650_000_000)
DEFINITIONS = {
    "total": ("int", "observations", "Matching SYN observations in the window"),
    "peak": ("int", "observations", "Maximum count in an anchored one-second bin"),
    "peak_share": ("float", "fraction", "Peak divided by total, or zero for empty windows"),
    "active_seconds": ("int", "bins", "Number of nonempty anchored one-second bins"),
    "std_per_second": ("float", "observations", "Population standard deviation of ten bin counts"),
    "mean_gap": ("float", "seconds", "Mean consecutive SYN gap, or zero if undefined"),
    "std_gap": ("float", "seconds", "Population standard deviation of consecutive SYN gaps"),
    "longest_gap": ("float", "seconds", "Longest consecutive SYN gap, or zero if undefined"),
    "rolling_peak": ("int", "observations", "Maximum count in a half-open one-second interval starting at a SYN"),
    "rolling_share": ("float", "fraction", "Rolling peak divided by total, or zero for empty windows"),
    "cluster_count": ("int", "clusters", "Number of groups split on SYN gaps strictly greater than the cutoff"),
    "multi_cluster_count": ("int", "clusters", "Number of groups containing at least two SYNs"),
    "clustered_share": ("float", "fraction", "Share of SYNs in groups with at least two SYNs"),
    "largest_cluster_share": ("float", "fraction", "Largest group size divided by total SYNs"),
    "cluster_size_cv": ("float", "ratio", "Population standard deviation of group sizes divided by mean size"),
    "mean_cluster_duration": ("float", "seconds", "Mean last-minus-first SYN time across groups"),
    "max_cluster_duration": ("float", "seconds", "Maximum last-minus-first SYN time across groups"),
    "mean_start_spacing": ("float", "seconds", "Mean difference between consecutive group starts"),
    "start_spacing_cv": ("float", "ratio", "Population standard deviation of group start spacings divided by mean spacing, zero if undefined"),
    "spacing_cv_defined": ("int", "indicator", "One when at least two consecutive start spacings with positive mean exist"),
    "mean_cluster_size": ("float", "observations", "Diagnostic mean group size"),
    "cluster_rule_score": ("float", "score", "Clustered share divided by one plus maximum group duration in seconds plus start-spacing CV, zero with fewer than two multi-SYN groups"),
}


def combined(window, gap_ns):
    ordered = np.asarray(window, dtype=np.int64)
    bins = np.bincount(ordered // SECOND, minlength=10)
    total = len(ordered)
    peak = int(bins.max())
    gaps = np.diff(ordered) / SECOND
    rolling = int((np.searchsorted(ordered, ordered + SECOND, side="left")
                   - np.arange(total)).max(initial=0))
    result = dict(total=total, peak=peak, peak_share=peak / total if total else 0,
                  active_seconds=int(np.count_nonzero(bins)), std_per_second=float(bins.std()),
                  mean_gap=float(gaps.mean()) if len(gaps) else 0,
                  std_gap=float(gaps.std()) if len(gaps) else 0,
                  longest_gap=float(gaps.max()) if len(gaps) else 0,
                  rolling_peak=rolling, rolling_share=rolling / total if total else 0)
    if not total:
        return result | dict.fromkeys(CLUSTER + DIAGNOSTICS, 0)
    clusters = np.split(ordered, np.flatnonzero(np.diff(ordered) > gap_ns) + 1)
    sizes = np.array([len(cluster) for cluster in clusters])
    durations = np.array([cluster[-1] - cluster[0] for cluster in clusters]) / SECOND
    spacings = np.diff([cluster[0] for cluster in clusters]) / SECOND
    mean_spacing = float(spacings.mean()) if len(spacings) else 0
    spacing_defined = len(spacings) >= 2 and mean_spacing > 0
    spacing_cv = float(spacings.std() / mean_spacing) if spacing_defined else 0
    clustered = sizes >= 2
    clustered_share = float(sizes[clustered].sum() / total)
    number_multi = int(clustered.sum())
    max_duration = float(durations.max())
    rule = clustered_share / (1 + max_duration + spacing_cv) if number_multi >= 2 else 0
    return result | dict(
        cluster_count=len(clusters), multi_cluster_count=number_multi,
        clustered_share=clustered_share, largest_cluster_share=float(sizes.max() / total),
        cluster_size_cv=float(sizes.std() / sizes.mean()),
        mean_cluster_duration=float(durations.mean()), max_cluster_duration=max_duration,
        mean_start_spacing=mean_spacing, start_spacing_cv=spacing_cv,
        spacing_cv_defined=int(spacing_defined), mean_cluster_size=float(sizes.mean()),
        cluster_rule_score=rule,
    )
