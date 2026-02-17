import os
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

# RRD file paths
RRD_PATHS = {
    "cpu_load": "/var/opennms/rrd/snmp/1/loadavg1.rrd",
    "if_in_octets": "/var/opennms/rrd/snmp/1/ens33-000c29e07f6e/ifHCInOctets.rrd",
    "if_out_octets": "/var/opennms/rrd/snmp/1/ens33-000c29e07f6e/ifHCOutOctets.rrd",
    "if_in_errors": "/var/opennms/rrd/snmp/1/ens33-000c29e07f6e/ifInErrors.rrd",
    "if_in_ucast_pkts": "/var/opennms/rrd/snmp/1/ens33-000c29e07f6e/ifHCInUcastPkts.rrd",
    "icmp_rtt": "/var/opennms/rrd/response/127.0.0.1/icmp.rrd",
    "tcp_connections": "/var/opennms/rrd/snmp/1/tcpCurrEstab.rrd"
}

# Anomaly detection config
ANOMALY_CONFIG = {
    "contamination": 0.1,  # Expected proportion of anomalies
    "n_estimators": 100,
    "random_state": 42,
    "window_size": 100,    # Data points for training
    "update_interval": 5   # Minutes between model updates
}

# Flask config
FLASK_CONFIG = {
    "host": "0.0.0.0",
    "port": 5000,
    "debug": True,
    "secret_key": "your-secret-key-here"
}

# Create directories
for directory in [DATA_DIR, MODELS_DIR, STATIC_DIR / "css", STATIC_DIR / "js"]:
    directory.mkdir(parents=True, exist_ok=True)
