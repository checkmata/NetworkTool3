#!/bin/bash

# OpenNMS Anomaly Detection Dashboard Startup Script

echo "========================================="
echo "OpenNMS Anomaly Detection Dashboard"
echo "========================================="

# Check if running as root
if [ "$EUID" -eq 0 ]; then 
    echo "WARNING: Running as root. Consider using a non-root user."
fi

# Check Python version
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
echo "Python version: $PYTHON_VERSION"

# Check dependencies
echo "Checking dependencies..."
if ! command -v rrdtool &> /dev/null; then
    echo "ERROR: rrdtool is not installed. Install with: sudo dnf install rrdtool"
    exit 1
fi

# Check RRD file access
echo "Checking RRD file access..."
if sudo [ ! -d "/var/opennms/rrd/snmp/1" ]; then
    echo "ERROR: RRD directory not found. Make sure OpenNMS is running."
    exit 1
fi

# Check if we can read RRD files
if ! sudo rrdtool info /var/opennms/rrd/snmp/1/loadavg1.rrd &> /dev/null; then
    echo "ERROR: Cannot read RRD files. Check permissions."
    exit 1
fi

# Install Python dependencies
echo "Installing Python dependencies..."
pip3 install -r requirements.txt

if [ $? -ne 0 ]; then
    echo "ERROR: Failed to install Python dependencies."
    exit 1
fi

# Create necessary directories
echo "Setting up directories..."
mkdir -p data models static/css static/js templates

# Check if templates exist
if [ ! -f "templates/index.html" ]; then
    echo "WARNING: templates/index.html not found. Creating basic template..."
    mkdir -p templates
    echo "<h1>Dashboard Template Missing</h1><p>Please create templates/index.html</p>" > templates/index.html
fi

# Check if we need to configure sudo access
echo "Checking sudo configuration..."
if ! sudo -n true 2>/dev/null; then
    echo "NOTE: You may be prompted for sudo password for RRD file access."
    echo "To avoid prompts, add this line to /etc/sudoers (use visudo):"
    echo "$(whoami) ALL=(ALL) NOPASSWD: /usr/bin/rrdtool"
fi

# Start the application
echo ""
echo "Starting dashboard..."
echo "Dashboard will be available at: http://localhost:5000"
echo "Press Ctrl+C to stop"
echo ""

# Run the Flask application
python3 app.py
