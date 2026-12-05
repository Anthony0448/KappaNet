"""Predeclared campaign roles. No flow-level random split or final-test tuning."""

import hashlib
import json
import os

PARTITIONS = ("train",) * 6 + ("validation",) * 3 + ("test",) * 3
PLAN_ID = hashlib.sha256(json.dumps(PARTITIONS).encode()).hexdigest()


def context():
    raw = os.environ.get("KAPPANET_CAMPAIGN_INDEX")
    if raw is None:
        return None
    index = int(raw)
    if not 0 <= index < len(PARTITIONS):
        raise ValueError("Campaign index outside the adaptation plan")
    return {"plan_id": PLAN_ID, "index": index, "partition": PARTITIONS[index]}
