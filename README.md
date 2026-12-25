# 🛡️ IoT Cyber Threat Intelligence Platform

A Streamlit dashboard for exploring and detecting cyber threats in IoT network traffic, built on the RT-IoT2022 dataset.

## Features

- **Overview:** key metrics and traffic mix, with auto-refresh
- **EDA:** dataset shape, missing values, statistics and attack distribution
- **Real-Time Traffic:** forward vs. backward packets (simulated from dataset samples)
- **Threat & Severity:** connections by severity level
- **AI Detection:** anomaly detection with Isolation Forest
- **Advanced Analytics:** feature correlation heatmap
- **Reports:** per-attack summary with CSV download

<!-- screenshots:start -->
## Screenshots

*Threat & Severity, Advanced Analytics, Insights and Reports show the earlier version of the app.*

### Overview
![Overview](screenshots/overview.png)

### Theme & Objectives
![Theme & Objectives](screenshots/theme-objectives.png)

### EDA
![EDA](screenshots/eda.png)

### Real-Time Traffic
![Real-Time Traffic](screenshots/real-time-traffic.png)

### Threat & Severity
![Threat & Severity](screenshots/threat-severity.png)

### AI Detection
![AI Detection](screenshots/ai-detection.png)

### Advanced Analytics
![Advanced Analytics](screenshots/advanced-analytics.png)

### Insights
![Insights](screenshots/insights.png)

### Reports
![Reports](screenshots/reports.png)
<!-- screenshots:end -->

## Dataset overview

![Records per traffic type](assets/attack_distribution.png)

123,117 records and 85 columns. Source: B. S. Sharmila and R. Nagapadma, *RT-IoT2022*, UCI Machine Learning Repository, [DOI 10.24432/C5P338](https://doi.org/10.24432/C5P338), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The copy in `data/` is gzip-compressed.

## Run locally

```bash
git clone https://github.com/YOUR-USERNAME/iot-cyber-threat-dashboard.git
cd iot-cyber-threat-dashboard
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## Project structure

```
app.py               Dashboard
data/                Compressed dataset
assets/              README chart
scripts/             Screenshot and chart generators
requirements.txt     Dependencies
```

## Severity levels

Assigned by this project, not part of the dataset: 1 normal traffic, 2 Nmap scans, 4 ARP poisoning and SSH brute force, 5 DoS and DDoS.

## Limitations

- "Live" traffic is random sampling from a static dataset. The Attack Intensity slider scales packet counts, including those of normal traffic.
- Isolation Forest is unsupervised with a fixed 6% anomaly rate, and its accuracy has not been evaluated against the labels.

## License

Code: MIT (see `LICENSE`). Dataset: CC BY 4.0.
