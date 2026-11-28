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


```sh
uv sync
uv run python src/KappaNet/load_data.py
```


```sh
uv run python src/KappaNet/dataset.py data/raw --output data/reports/dataset.json
```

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

