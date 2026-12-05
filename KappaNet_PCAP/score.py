import argparse
import csv
import json
from pathlib import Path
import sys
import time
import joblib
import numpy as np
import sklearn
from core import FEATURES, VERSION, WINDOW


def lines(f, follow):
    pending = ''
    while True:
        chunk = f.readline()
        if chunk:
            pending += chunk
            if pending.endswith('\n'):
                yield pending
                pending = ''
        elif follow:
            time.sleep(0.2)
        else:
            if pending:
                raise ValueError('Incomplete final CSV record')
            return


def main():
    p = argparse.ArgumentParser(description='Score complete CSV windows; --follow waits for new rows')
    p.add_argument('--model', required=True)
    p.add_argument('--input', required=True)
    p.add_argument('--out', required=True)
    p.add_argument('--follow', action='store_true')
    a = p.parse_args()
    artifact = joblib.load(a.model)  # Load only your own trusted model file.
    if artifact['schema'] != VERSION or artifact['features'] != FEATURES:
        p.error('Feature contract differs from model')
    if artifact['sklearn_version'] != sklearn.__version__:
        p.error('Install the same scikit-learn version as training: '+artifact['sklearn_version'])
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    count = 0
    try:
        with open(a.input) as source, open(a.out, 'x') as output:
            for row in csv.DictReader(lines(source, a.follow)):
                x = np.array([[float(row[k]) for k in FEATURES]])
                if not np.isfinite(x).all() or (x < 0).any():
                    raise ValueError('Invalid input features')
                start = time.perf_counter()
                score = float(-artifact['model'].score_samples(np.log1p(x))[0])
                result = dict(session_id=row['session_id'], window_start=float(row['window_start']),
                              src_ip=row['src_ip'], dst_ip=row['dst_ip'],
                              anomaly_score=score, alert=score > artifact['threshold'],
                              peak_alert=int(row['peak_syn_per_second']) > artifact['peak_threshold'],
                              count_alert=int(row['syn_packets']) > artifact['count_threshold'],
                              scoring_ms=(time.perf_counter()-start)*1000)
                if a.follow:
                    result['seconds_after_window_close'] = time.time() - (result['window_start'] + WINDOW)
                output.write(json.dumps(result)+'\n')
                output.flush()
                count += 1
                if result['alert'] or result['count_alert'] or result['peak_alert']:
                    print(json.dumps(result), flush=True)
    except KeyboardInterrupt:
        pass
    print(f'Scored {count} windows', file=sys.stderr)

if __name__ == '__main__':
    main()
