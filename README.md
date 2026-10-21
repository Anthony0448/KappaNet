<a id="readme-top"></a>

<br />
<div align="center">
<h1 align="center">KappaNet</h1>

  <p align="center">
    <i>Intrusion Detection</i>
    <br />
    <br />
  </p>
</div>

## About

Use machine learning to detect network anomalies and determine the type of attack by learning from UC Irvine's Kitsune dataset.

Two stage detection:
1. Anomaly Detection with Unsupervised Learning
2. Attack Classification using Distributed Bagging


## Getting Started

You will need ~? GB(TBD) of space to store a subset of the dataset locally.

<!--
### Setup
* load dataset
  ```sh
  python3 placeholder.py
  ```

### Usage

SETUP DESCRIPTION HERE

<p align="right">(<a href="#readme-top">back to top</a>)</p>

-->

## Roadmap

🤔 Preparations
- [ ] Sample dataset to explore useful labels
- [ ] Clean dataset

🧠 Training
- [ ] Train anomaly detector using IsolationForest
    - [ ] Evaluate quality and test on larger random dataset
- [ ] Train attack classifier for identification of attacks

✨ UI
- [ ] GUI for graphical user interactions
    - [ ] Random Data Generator for toy detection

🤓 Stretch Goals
- [ ] Real-time OS deployment with performance metrics
- [ ] Stage 2: Transition into specialist classification models with confidence quorum
    - *example: need min. 2/3 votes to classify as certain attack*
- [ ] Extend detectable attacks beyond 1 dataset
    - *MiM attacks*

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Acknowledgments

### Dataset

*This project uses the [Kitsune Network Attack](https://archive.ics.uci.edu/dataset/516/kitsune+network+attack+dataset)
dataset from the UC Irvine Machine Learning Repository.*

Dataset:
Kitsune Network Attack [Dataset]. (2019).
UCI Machine Learning Repository.
https://doi.org/10.24432/C5D90Q

Original paper:
Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai,
"Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection,"
NDSS 2018.
https://doi.org/10.14722/ndss.2018.23204

The dataset is licensed under CC BY 4.0.

<p align="right">(<a href="#readme-top">back to top</a>)</p>
