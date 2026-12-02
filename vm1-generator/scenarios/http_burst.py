"""http_burst scenario entry point; shared bounded scheduling lives in lab.traffic."""

from lab.traffic import run_scenario


def run(config, experiment_id, output, overrides=None):
    return run_scenario(config, "http_burst", experiment_id, output, overrides)
