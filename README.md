## IoT Cyber Threat Intelligence Dashboard

An interactive Streamlit dashboard for analyzing IoT network traffic, exploring cybersecurity threats, visualizing attack patterns, and identifying anomalous network behavior using machine learning.

## Project Overview

This project analyzes IoT network traffic using the RT-IoT2022 dataset. It provides interactive visualizations, exploratory data analysis, threat severity analysis, and machine-learning-based anomaly detection.

The dashboard is designed to demonstrate how data analytics and machine learning can support cybersecurity monitoring and threat intelligence.

## Key Features

- **Exploratory Data Analysis:** Dataset overview, missing-value analysis, and descriptive statistics.
- **Attack Distribution:** Visual analysis of different IoT attack categories.
- **Network Traffic Monitoring:** Interactive traffic visualizations.
- **Threat Severity Analysis:** Categorization and visualization of threat severity.
- **AI-Based Anomaly Detection:** Isolation Forest for identifying unusual network behavior.
- **Advanced Analytics:** Correlation analysis of network traffic features.
- **Threat Intelligence Reports:** Generate and download summarized CSV reports.

## Technologies Used

- Python
- Streamlit
- Pandas
- NumPy
- Plotly
- Scikit-learn
- Isolation Forest
- K-Means (imported in the application)

## Dataset

**RT-IoT2022 Dataset**

Source: UCI Machine Learning Repository.

The dataset contains IoT network traffic records and attack categories used for cybersecurity analysis.

## Installation and Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/Jabran3481/iot-cyber-threat-dashboard.git
   ```

2. Navigate to the project directory:

   ```bash
   cd iot-cyber-threat-dashboard
   ```

3. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

4. Extract the dataset and place `RT_IOT2022.csv` in the project directory, as expected by the application.

5. Run the dashboard:

   ```bash
   streamlit run app4.py
   ```

## Machine Learning Approach

The project uses the Isolation Forest algorithm to identify anomalous network traffic based on selected traffic features, including flow duration and forward/backward packet counts.

StandardScaler is used for feature scaling before anomaly detection.

## Project Objective

To demonstrate the application of data analytics, interactive visualization, and machine learning techniques in understanding IoT network traffic and identifying potentially suspicious patterns.

## Author

**Muhammad Jabran**

BS Mathematics (Data Science)  
Namal University, Mianwali

GitHub: https://github.com/Jabran3481
