<a id="readme-top"></a>

<br />
<div align="center">
<h1 align="center">KappaNet</h1>

  <p align="center">
    <i>Real-time On-Device Anomaly Detection</i>
    <br />
    <br />
  </p>
</div>

## About

Use machine learning to detect network anomalies unusual to regular use


## Getting Started

### Download the training dataset (macOS)

```sh
uv sync
uv run python src/KappaNet/load_data.py
```

Select `1` to download and extract
[CICIDS2017 from Kaggle](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset).
Select `2` to list downloaded CSVs, or `x` to exit.

The script keeps the ZIP in `data/prep/` and extracts CSVs into `data/raw/`,
preserving archive directories. Data paths resolve to the repository's data folder regardless of the working directory. Downloads show
byte progress; extraction shows file progress. Completed archives are reused,
existing CSVs are skipped without verification, and interrupted files restart on
the next run. No recordings are deleted. `data/` is ignored by Git.

If Kaggle requires authentication, the script explains where to save a manually
downloaded ZIP before retrying. No credentials are requested or stored.

### Inspect the training dataset (macOS)

After downloading, run from the project folder:

```sh
uv run python src/KappaNet/dataset.py data/raw --output data/reports/dataset.json
```

The inspector recursively reads CSVs in chunks and prints a JSON report. It lists
original and trimmed headers, duplicate headers, row counts, observed column types,
missing values, numeric infinities, label counts, and up to three sample rows per
benign/non-benign group. Sample values follow `sample_columns`; labels are separate.
Only a trimmed, case-insensitive `Label` header is recognized. `BENIGN` identifies
benign samples; all other non-missing labels enter the non-benign sample group.
These conventions will be checked against the actual dataset before training.

`--workers 4` uses up to four processes, one CSV per task, capped by the available
CPU count and number of files. Use `--workers 1` for sequential inspection. Results
remain in file order. Each process reads its own chunks, so more workers use more
memory. Downloading and extraction remain sequential.

`--chunk-size 100000` controls memory per worker and `--samples 3` controls sample counts.
Dtypes are inferred per chunk, so a column can report several types. Different
column names or ordering across files produce a warning. Missing/ambiguous labels
or unreadable files produce errors and a nonzero exit status; other files are still
inspected. No model is trained and no feature set is assumed.

Run the fixture-based checks:

```sh
PYTHONPATH=src uv run python -m unittest discover -s tests -v
```

Next: use the actual dataset findings to define reproducible completed-flow
features for an eBPF collector. Inference will run in user-space Python.


## Roadmap

🤔 Preparations
- [ ] eBPF to expose raw network flow
- [ ] log relevant details in stream

🧠 Training
- [ ] Train and evaluate a dataset-based Isolation Forest anomaly detector

🤓 Stretch Goals
- [ ] Real-time OS deployment with performance metrics
- [ ] Performance testing and optimization

<p align="right">(<a href="#readme-top">back to top</a>)</p>

