"""Train on curated benign windows; calibrate and compare against a count rule."""
import argparse
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, average_precision_score
from core import FEATURES, META, VERSION, WINDOW


def load_manifest(path):
    path = Path(path)
    manifest = pd.read_csv(path)
    required = {'path', 'session_id', 'label', 'split', 'start', 'end'}
    if not required.issubset(manifest.columns):
        raise ValueError('Manifest columns must include '+str(sorted(required)))
    parts, assigned = [], {}
    for r in manifest.to_dict('records'):
        if r['label'] not in ('benign', 'attack') or r['split'] not in ('train', 'val', 'test'):
            raise ValueError('Invalid label or split')
        session = str(r['session_id'])
        if session in assigned and assigned[session] != r['split']:
            raise ValueError('A session cannot occur in multiple splits: '+session)
        assigned[session] = r['split']
        d = pd.read_csv(path.parent / r['path'])
        if not set(META + FEATURES).issubset(d.columns) or d.empty:
            raise ValueError('Missing columns or empty window file: '+r['path'])
        if not d.session_id.astype(str).eq(session).all():
            raise ValueError('Session ID differs from manifest: '+r['path'])
        # Only windows fully contained in a curated interval are included.
        if pd.notna(r['start']):
            d = d[d.window_start >= float(r['start'])]
        if pd.notna(r['end']):
            d = d[d.window_start + WINDOW <= float(r['end'])]
        d = d.copy()
        d['label'], d['split'] = r['label'], r['split']
        parts.append(d)
    data = pd.concat(parts, ignore_index=True)
    if data.duplicated(META).any():
        raise ValueError('Duplicate/overlapping window assignments in manifest')
    x = data[FEATURES].to_numpy(float)
    if not np.isfinite(x).all() or (x < 0).any():
        raise ValueError('Invalid feature values')
    for split in ['train', 'val', 'test']:
        if not len(data[data.split == split]):
            raise ValueError('Empty split: '+split)
    if not data[data.split == 'train'].label.eq('benign').all():
        raise ValueError('Isolation Forest training must be curated benign only')
    if not data[data.split == 'val'].label.eq('benign').all():
        raise ValueError('Use benign-only validation for this FPR calibration')
    if set(data[data.split == 'test'].label) != {'attack', 'benign'}:
        raise ValueError('Final test needs both benign and attack windows')
    return data


def metrics(y, score, threshold):
    pred = score > threshold  # strict inequality handles ties conservatively
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return dict(TN=int(tn), FP=int(fp), FN=int(fn), TP=int(tp),
                recall=float(tp/(tp+fn)) if tp+fn else None,
                false_positive_rate=float(fp/(fp+tn)) if fp+tn else None,
                precision=float(tp/(tp+fp)) if tp+fp else None,
                average_precision=float(average_precision_score(y, score)) if np.any(y) else None)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--manifest', required=True)
    p.add_argument('--out', required=True)
    p.add_argument('--fpr', type=float, default=0.01)
    a = p.parse_args()
    if not 0 < a.fpr < 1:
        p.error('--fpr must be between zero and one')
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    d = load_manifest(a.manifest)
    train = d[d.split == 'train']
    val = d[d.split == 'val']
    test = d[d.split == 'test'].copy()
    model = IsolationForest(n_estimators=200, max_samples='auto', random_state=42, n_jobs=-1)
    model.fit(np.log1p(train[FEATURES].to_numpy(float)))
    vscore = -model.score_samples(np.log1p(val[FEATURES].to_numpy(float)))
    threshold = float(np.quantile(vscore, 1-a.fpr, method='higher'))
    rule_threshold = float(np.quantile(val.syn_packets, 1-a.fpr, method='higher'))
    peak_threshold = float(np.quantile(val.peak_syn_per_second, 1-a.fpr, method='higher'))
    scores = -model.score_samples(np.log1p(test[FEATURES].to_numpy(float)))
    y = test.label.eq('attack').to_numpy(int)
    artifact = dict(model=model, schema=VERSION, features=FEATURES, window_seconds=WINDOW,
                    threshold=threshold, count_threshold=rule_threshold, peak_threshold=peak_threshold,
                    preprocessing='numpy.log1p', sklearn_version=sklearn.__version__)
    joblib.dump(artifact, out/'model.joblib')
    test['anomaly_score'] = scores
    test['alert'] = scores > threshold
    test['count_alert'] = test.syn_packets > rule_threshold
    test['peak_alert'] = test.peak_syn_per_second > peak_threshold
    test.to_csv(out/'test_predictions.csv', index=False)
    report = dict(schema=VERSION, sklearn_version=sklearn.__version__, threshold=threshold,
                  target_validation_fpr=a.fpr, observed_validation_fpr=float(np.mean(vscore > threshold)),
                  observed_count_validation_fpr=float(np.mean(val.syn_packets > rule_threshold)),
                  count_threshold=rule_threshold, counts=d.groupby(['split','label']).size().to_dict(),
                  isolation_forest=metrics(y, scores, threshold),
                  peak_threshold=peak_threshold, observed_peak_validation_fpr=float(np.mean(val.peak_syn_per_second > peak_threshold)),
                  peak_rule=metrics(y, test.peak_syn_per_second.to_numpy(), peak_threshold),
                  count_rule=metrics(y, test.syn_packets.to_numpy(), rule_threshold),
                  per_session={s: metrics(g.label.eq('attack').to_numpy(int), g.anomaly_score.to_numpy(), threshold)
                               for s,g in test.groupby('session_id')})
    report['counts'] = {str(k):int(v) for k,v in report['counts'].items()}
    # Duplicate feature vectors are common with counts; report, do not silently delete.
    tr = set(map(tuple, train[FEATURES].to_numpy()))
    report['test_feature_vector_overlap_fraction'] = float(np.mean([tuple(r) in tr for r in test[FEATURES].to_numpy()]))
    report['warnings'] = ['Laboratory/benchmark results do not establish production or zero-day detection.']
    if len(val) < 1000:
        report['warnings'].append('Small calibration sample. Report observed counts and rates on independent sessions.')
    (out/'metrics.json').write_text(json.dumps(report, indent=2))
    (out/'feature_schema.json').write_text(json.dumps({k:v for k,v in artifact.items() if k!='model'}, indent=2))
    print(json.dumps(report, indent=2))

if __name__ == '__main__':
    main()
