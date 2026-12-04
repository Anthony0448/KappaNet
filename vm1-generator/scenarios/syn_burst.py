"""Bounded SYN-only scenario; implementation in lab.traffic."""

from lab.traffic import run_scenario


def run(config, experiment_id, output, overrides=None):
    return run_scenario(config, "syn_burst", experiment_id, output, overrides)
