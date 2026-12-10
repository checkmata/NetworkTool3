import math
import subprocess
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import json
import time
from config import RRD_PATHS, DATA_DIR
import os
import random

class RRDCollector:
    def __init__(self):
        self.metrics = list(RRD_PATHS.keys())
    
    def fetch_rrd_data(self, rrd_path, hours_back=24, step=300):
        """Fetch data from RRD file using rrdtool - FIXED VERSION"""
        try:
            # Calculate start time (now - hours_back)
            end_time = int(time.time())
            start_time = end_time - (hours_back * 3600)
            
            # FIX: Use integer timestamps, not strings with decimals
            # Run rrdtool fetch command
            cmd = [
                'rrdtool', 'fetch', rrd_path,
                'AVERAGE', '-s', str(int(start_time)), '-e', str(int(end_time))
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                print(f"Error fetching {rrd_path}: {result.stderr}")
                # Try alternative approach if standard fetch fails
                return self.fetch_rrd_data_alternative(rrd_path, hours_back)
            
            # Parse rrdtool output
            lines = result.stdout.strip().split('\n')
            if len(lines) < 3:
                return None
            
            # Parse data (skip header lines)
            timestamps = []
            values = []
            
            for line in lines[1:]:  # The first line lists the data sources.
                parts = line.strip().split(':')
                if len(parts) == 2:
                    timestamp = parts[0].strip()
                    value = parts[1].strip()
                    
                    if timestamp and value != '-nan':
                        try:
                            sample = float(value)
                            if math.isfinite(sample):
                                timestamps.append(int(timestamp))
                                values.append(sample)
                        except ValueError:
                            continue
            
            if not timestamps:
                return None
                
            return pd.DataFrame({
                'timestamp': timestamps,
                'value': values
            })
            
        except Exception as e:
            print(f"Exception fetching {rrd_path}: {str(e)}")
            return None
    
    def fetch_rrd_data_alternative(self, rrd_path, hours_back=24):
        """Alternative method to fetch RRD data using lastupdate"""
        try:
            # Use rrdtool lastupdate to get current value
            cmd_last = ['rrdtool', 'lastupdate', rrd_path]
            result_last = subprocess.run(cmd_last, capture_output=True, text=True, timeout=30)
            
            if result_last.returncode != 0:
                return None
                
            # Parse lastupdate output
            lines = result_last.stdout.strip().split('\n')
            if len(lines) < 3:
                return None
                
            # Get the last value
            last_line = lines[-1]
            parts = last_line.split()
            if len(parts) >= 2:
                try:
                    timestamp = int(parts[0])
                    value = float(parts[1])
                    
                    if not math.isfinite(value):
                        return None

                    # Create a simple DataFrame with just the latest value
                    return pd.DataFrame({
                        'timestamp': [timestamp],
                        'value': [value]
                    })
                except ValueError:
                    pass
                    
            return None
            
        except Exception as e:
            print(f"Alternative fetch failed for {rrd_path}: {str(e)}")
            return None
    
    def collect_all_metrics(self, hours_back=24):
        """Collect all metrics and save to JSON"""
        all_data = {}
        current_time = int(time.time())
        
        for metric_name, rrd_path in RRD_PATHS.items():
            print(f"Collecting {metric_name} from {rrd_path}")
            df = self.fetch_rrd_data(rrd_path, hours_back)
            
            if df is not None and not df.empty:
                # Convert timestamps to datetime
                df['datetime'] = pd.to_datetime(df['timestamp'], unit='s')
                df = df.set_index('datetime')
                
                # Resample to 5-minute intervals
                df_resampled = df['value'].resample('5min').mean().ffill()
                
                # Store in dictionary
                all_data[metric_name] = {
                    'timestamps': df_resampled.index.strftime('%Y-%m-%d %H:%M:%S').tolist(),
                    'values': df_resampled.fillna(0).tolist(),
                    'latest': df_resampled.iloc[-1] if len(df_resampled) > 0 else 0
                }
                
                # Save individual metric
                self.save_metric_data(metric_name, df_resampled)
        
        # Save combined data
        filename = DATA_DIR / f"metrics_{current_time}.json"
        with open(filename, 'w') as f:
            json.dump(all_data, f, indent=2)
        
        # Keep only last 24 hours of data files
        self.cleanup_old_files()
        
        return all_data
    
    def save_metric_data(self, metric_name, data):
        """Save metric data to CSV for historical tracking"""
        csv_file = DATA_DIR / f"{metric_name}_history.csv"
        
        if csv_file.exists():
            df_existing = pd.read_csv(csv_file, index_col=0, parse_dates=True)
            df_combined = pd.concat([df_existing, data.to_frame(name='value')])
            df_combined = df_combined[~df_combined.index.duplicated(keep='last')]
        else:
            df_combined = data.to_frame(name='value')
        
        df_combined.to_csv(csv_file)
        return df_combined
    
    def get_latest_data(self):
        """Get the most recent data point for each metric"""
        latest_data = {}
        current_time = int(time.time())
        
        for metric_name, rrd_path in RRD_PATHS.items():
            # Get last 10 minutes of data
            df = self.fetch_rrd_data(rrd_path, hours_back=0.167)  # 10 minutes
            
            if df is not None and not df.empty:
                latest_value = df['value'].iloc[-1]
                latest_data[metric_name] = {
                    'value': float(latest_value),
                    'timestamp': current_time,
                    'human_time': datetime.fromtimestamp(current_time).strftime('%H:%M:%S')
                }
            else:
                # If no data, use a default value
                latest_data[metric_name] = {
                    'value': 0.0,
                    'timestamp': current_time,
                    'human_time': datetime.fromtimestamp(current_time).strftime('%H:%M:%S')
                }
        
        return latest_data
    
    def cleanup_old_files(self, hours_to_keep=24):
        """Remove old data files"""
        cutoff_time = time.time() - (hours_to_keep * 3600)
        
        for file in DATA_DIR.glob("metrics_*.json"):
            try:
                file_time = int(file.stem.split('_')[1])
                if file_time < cutoff_time:
                    file.unlink()
            except:
                pass
    
    def simulate_attack_data(self):
        """Simulate attack scenarios for testing anomaly detection"""
        attack_data = {}
        
        # Normal baseline values
        baselines = {
            'cpu_load': 10.0,
            'if_in_octets': 1000000,
            'if_out_octets': 500000,
            'if_in_errors': 0.1,
            'if_in_ucast_pkts': 1000,
            'icmp_rtt': 0.5,
            'tcp_connections': 50
        }
        
        # Simulate different attack patterns
        attack_patterns = {
            'ddos': {
                'if_in_octets': 50000000,  # 50 Mbps flood
                'if_out_octets': 10000000,
                'if_in_ucast_pkts': 50000,
                'cpu_load': 80.0,
                'tcp_connections': 1000
            },
            'port_scan': {
                'tcp_connections': 200,
                'if_in_errors': 50.0,
                'cpu_load': 40.0
            },
            'icmp_flood': {
                'icmp_rtt': 1000.0,  # High latency
                'cpu_load': 60.0
            },
            'normal': baselines
        }
        
        # Randomly select an attack pattern
        pattern_name = random.choice(list(attack_patterns.keys()))
        pattern = attack_patterns[pattern_name]
        
        current_time = int(time.time())
        for metric in self.metrics:
            if metric in pattern:
                value = pattern[metric]
            else:
                value = baselines.get(metric, 0)
            
            # Add some random noise
            noise = random.uniform(-0.1, 0.1) * value
            value += noise
            
            attack_data[metric] = {
                'value': float(value),
                'timestamp': current_time,
                'human_time': datetime.fromtimestamp(current_time).strftime('%H:%M:%S'),
                'attack_type': pattern_name if pattern_name != 'normal' else None
            }
        
        return attack_data

# Singleton instance
collector = RRDCollector()
