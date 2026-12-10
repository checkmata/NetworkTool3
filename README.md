# OpenNMS Anomaly Dashboard

A monitoring project that reads time-series data from OpenNMS RRD files, detects unusual behavior with scikit-learn, and displays metrics and anomalies in a web dashboard.

## What it does

- Collects CPU load, interface traffic and errors, ICMP round-trip time, and TCP connection counts from configured RRD files.
- Trains anomaly detection models, including Isolation Forest, on historical data and scores recent samples.
- Serves current metrics, historical series, and anomaly results through Flask endpoints, with live anomaly updates over Socket.IO.

## Run locally

Use a Linux lab with Python 3.11, `rrdtool`, and read access to the relevant OpenNMS RRD files. Update `RRD_PATHS` in [config.py](config.py) for your monitored node and interfaces. The paths in the repository reflect the original lab.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open [http://localhost:5000](http://localhost:5000). To restrict access to your own machine, set `FLASK_CONFIG["host"]` to `127.0.0.1` in [config.py](config.py).

## Project layout

| File | Role |
| --- | --- |
| [collector.py](collector.py) | Reads and prepares OpenNMS RRD metrics. |
| [detector.py](detector.py) | Trains models and scores observations. |
| [app.py](app.py) | Runs the dashboard, API, and Socket.IO updates. |
| [config.py](config.py) | Defines RRD paths, model settings, and the Flask configuration. |
