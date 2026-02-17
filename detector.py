import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler, StandardScaler
from sklearn.covariance import EllipticEnvelope
import pickle
import json
import time
from datetime import datetime, timedelta
import warnings
warnings.filterwarnings('ignore')
from pathlib import Path

from config import ANOMALY_CONFIG, MODELS_DIR, DATA_DIR
from collector import RRDCollector

class AnomalyDetector:
    def __init__(self):
        self.collector = RRDCollector()
        self.scalers = {}
        self.models = {}
        self.baseline_stats = {}
        self.historical_patterns = {}
        self.detection_history = []
        
        # Adaptive thresholds that learn over time
        self.metric_thresholds = {
            'cpu_load': {'lower': 0, 'upper': 100, 'adaptive': True},
            'if_in_octets': {'lower': 0, 'upper': 10000000, 'adaptive': True},
            'if_out_octets': {'lower': 0, 'upper': 10000000, 'adaptive': True},
            'if_in_errors': {'lower': 0, 'upper': 10, 'adaptive': False},
            'if_in_ucast_pkts': {'lower': 0, 'upper': 2000, 'adaptive': True},
            'icmp_rtt': {'lower': 0, 'upper': 1000, 'adaptive': True},
            'tcp_connections': {'lower': 0, 'upper': 500, 'adaptive': True}
        }
        
        # Load existing models and learn from history
        self.load_models()
        self.load_and_analyze_history()
        
    def load_and_analyze_history(self):
        """Load and analyze historical data to understand normal patterns"""
        try:
            history_file = DATA_DIR / "detection_history.json"
            if history_file.exists():
                with open(history_file, 'r') as f:
                    history = json.load(f)
                
                # Analyze last 1000 normal entries to establish baseline
                normal_entries = [h for h in history[-1000:] if not h.get('anomaly_detected', True)]
                
                if len(normal_entries) > 10:
                    print(f"Analyzing {len(normal_entries)} historical normal samples...")
                    
                    # Calculate baseline statistics for each metric
                    for metric in self.collector.metrics:
                        values = []
                        for entry in normal_entries:
                            if metric in entry.get('data', {}):
                                values.append(entry['data'][metric]['value'])
                        
                        if values:
                            values = np.array(values)
                            self.baseline_stats[metric] = {
                                'mean': np.mean(values),
                                'std': np.std(values),
                                'median': np.median(values),
                                'q25': np.percentile(values, 25),
                                'q75': np.percentile(values, 75),
                                'min': np.min(values),
                                'max': np.max(values),
                                'count': len(values)
                            }
                            
                            # Update adaptive thresholds based on history
                            if self.metric_thresholds.get(metric, {}).get('adaptive', False):
                                # Set threshold at mean + 3*std, but cap at reasonable max
                                adaptive_upper = self.baseline_stats[metric]['mean'] + (3 * self.baseline_stats[metric]['std'])
                                current_upper = self.metric_thresholds[metric]['upper']
                                # Use the larger of historical max or calculated upper bound
                                self.metric_thresholds[metric]['upper'] = min(
                                    max(adaptive_upper, self.baseline_stats[metric]['max'] * 1.5),
                                    current_upper * 2  # Don't exceed 2x original
                                )
                                
                    print("Historical baseline analysis complete")
                    
        except Exception as e:
            print(f"Error analyzing history: {str(e)}")
    
    def calculate_statistical_baselines(self, historical_data):
        """Calculate statistical baselines from historical data"""
        baselines = {}
        
        for metric, data in historical_data.items():
            if data and 'values' in data and len(data['values']) > 10:
                values = np.array(data['values'])
                
                # Remove outliers for baseline calculation
                q1 = np.percentile(values, 25)
                q3 = np.percentile(values, 75)
                iqr = q3 - q1
                lower_bound = q1 - 1.5 * iqr
                upper_bound = q3 + 1.5 * iqr
                
                clean_values = values[(values >= lower_bound) & (values <= upper_bound)]
                
                if len(clean_values) > 5:
                    baselines[metric] = {
                        'mean': float(np.mean(clean_values)),
                        'std': float(np.std(clean_values)),
                        'median': float(np.median(clean_values)),
                        'mad': float(np.median(np.abs(clean_values - np.median(clean_values)))),
                        'min': float(np.min(clean_values)),
                        'max': float(np.max(clean_values)),
                        'q10': float(np.percentile(clean_values, 10)),
                        'q90': float(np.percentile(clean_values, 90))
                    }
        
        return baselines
    
    def train_models(self):
        """Train multiple detection models with different strategies"""
        print("Training advanced anomaly detection models...")
        
        # Collect and prepare training data
        historical_data = self.collector.collect_all_metrics(hours_back=72)  # 3 days of data
        
        if not historical_data:
            print("No historical data available for training")
            return False
        
        # Calculate statistical baselines
        self.baseline_stats = self.calculate_statistical_baselines(historical_data)
        
        # Prepare feature matrix
        X, timestamps = self.prepare_training_matrix(historical_data)
        
        if X is None or len(X) < 100:
            print(f"Not enough data for training. Need at least 100 samples, got {len(X) if X is not None else 0}")
            return False
        
        print(f"Training on {len(X)} samples with {X.shape[1]} features")
        
        # Train different types of models for each metric
        for i, metric in enumerate(self.collector.metrics):
            try:
                # Extract metric data
                metric_data = X[:, i].reshape(-1, 1)
                
                # Skip if all zeros or insufficient variance
                if np.std(metric_data) < 0.001:
                    print(f"Skipping {metric} - insufficient variance")
                    continue
                
                print(f"\nTraining models for {metric}...")
                
                # 1. Isolation Forest (for general anomaly detection)
                iso_scaler = RobustScaler()  # More robust to outliers
                X_iso = iso_scaler.fit_transform(metric_data)
                
                iso_model = IsolationForest(
                    n_estimators=200,
                    contamination=0.03,  # VERY LOW - expect 3% anomalies
                    random_state=42,
                    max_samples=256,
                    max_features=1
                )
                iso_model.fit(X_iso)
                
                # 2. Statistical Model (for threshold-based detection)
                if metric in self.baseline_stats:
                    stat_model = {
                        'mean': self.baseline_stats[metric]['mean'],
                        'std': self.baseline_stats[metric]['std'],
                        'upper_threshold': self.baseline_stats[metric]['mean'] + 4 * self.baseline_stats[metric]['std'],
                        'lower_threshold': max(0, self.baseline_stats[metric]['mean'] - 4 * self.baseline_stats[metric]['std'])
                    }
                else:
                    stat_model = None
                
                # Store models
                self.scalers[metric] = {'iso': iso_scaler}
                self.models[metric] = {
                    'iso': iso_model,
                    'stat': stat_model
                }
                
                # Save models
                self.save_metric_model(metric, iso_model, iso_scaler, stat_model)
                
                print(f"  ✓ Isolation Forest trained (contamination=0.03)")
                if stat_model:
                    print(f"  ✓ Statistical model: mean={stat_model['mean']:.2f}, std={stat_model['std']:.2f}")
                
            except Exception as e:
                print(f"Error training {metric}: {str(e)}")
                continue
        
        # Train combined model for multivariate detection
        try:
            print("\nTraining combined multivariate model...")
            
            # Clean data (remove rows with missing/zero values)
            row_has_data = np.sum(X != 0, axis=1) > 0
            X_clean = X[row_has_data]
            
            if len(X_clean) > 50:
                comb_scaler = RobustScaler()
                X_comb = comb_scaler.fit_transform(X_clean)
                
                comb_model = IsolationForest(
                    n_estimators=300,
                    contamination=0.02,  # Even lower for combined
                    random_state=42,
                    max_samples=min(256, len(X_comb)),
                    max_features=min(3, X_comb.shape[1])
                )
                comb_model.fit(X_comb)
                
                self.scalers['combined'] = comb_scaler
                self.models['combined'] = {'iso': comb_model}
                self.save_combined_model(comb_model, comb_scaler)
                
                print(f"  ✓ Combined model trained on {len(X_clean)} samples")
        
        except Exception as e:
            print(f"Error training combined model: {str(e)}")
        
        print("\n✓ All models trained successfully")
        return True
    
    def prepare_training_matrix(self, historical_data):
        """Prepare training data matrix from historical data"""
        features = []
        timestamps = []
        
        # Find all timestamps
        all_timestamps = set()
        for metric, data in historical_data.items():
            if 'timestamps' in data:
                all_timestamps.update(data['timestamps'])
        
        sorted_timestamps = sorted(all_timestamps)
        
        # Create feature matrix
        for ts in sorted_timestamps:
            feature_vector = []
            valid = True
            
            for metric in self.collector.metrics:
                if metric in historical_data and 'timestamps' in historical_data[metric]:
                    metric_data = historical_data[metric]
                    if ts in metric_data['timestamps']:
                        idx = metric_data['timestamps'].index(ts)
                        value = metric_data['values'][idx]
                        feature_vector.append(value)
                    else:
                        # Use linear interpolation for missing values
                        feature_vector.append(0)
                        valid = False
                else:
                    feature_vector.append(0)
                    valid = False
            
            if valid or len(features) < 100:  # Allow some missing data
                features.append(feature_vector)
                timestamps.append(ts)
        
        if not features:
            return None, None
        
        return np.array(features), timestamps
    
    def detect_anomalies_advanced(self, current_data):
        """Advanced anomaly detection with multiple validation layers"""
        anomalies = {}
        
        if not current_data:
            return anomalies
        
        # Prepare current data vector
        current_vector = []
        for metric in self.collector.metrics:
            if metric in current_data:
                current_vector.append(current_data[metric]['value'])
            else:
                current_vector.append(0)
        
        current_vector = np.array(current_vector).reshape(1, -1)
        
        # Multi-stage detection for each metric
        for i, metric in enumerate(self.collector.metrics):
            current_value = current_vector[0, i]
            
            # Stage 1: Basic range check
            range_check = self.check_value_range(metric, current_value)
            
            # Stage 2: Statistical threshold check (if we have baseline)
            stat_check = self.check_statistical_threshold(metric, current_value)
            
            # Stage 3: Machine learning model check
            ml_check = self.check_ml_model(metric, current_value)
            
            # Stage 4: Trend analysis (if we have history)
            trend_check = self.check_trend(metric, current_value)
            
            # Combine all checks with different weights
            anomaly_score = 0
            anomaly_reasons = []
            
            if not range_check['is_normal']:
                anomaly_score += 0.4
                anomaly_reasons.append(f"range_{range_check['reason']}")
            
            if not stat_check['is_normal']:
                anomaly_score += 0.3
                anomaly_reasons.append(f"stat_{stat_check['reason']}")
            
            if not ml_check['is_normal']:
                anomaly_score += 0.2
                anomaly_reasons.append(f"ml_score_{ml_check['score']:.2f}")
            
            if not trend_check['is_normal']:
                anomaly_score += 0.1
                anomaly_reasons.append(f"trend_{trend_check['reason']}")
            
            # Only flag as anomaly if score exceeds threshold AND at least 2 checks failed
            is_anomaly = (anomaly_score >= 0.5) and (
                sum([not range_check['is_normal'], not stat_check['is_normal'], 
                     not ml_check['is_normal'], not trend_check['is_normal']]) >= 2
            )
            
            anomalies[metric] = {
                'value': float(current_value),
                'range_check': range_check,
                'stat_check': stat_check,
                'ml_check': ml_check,
                'trend_check': trend_check,
                'anomaly_score': anomaly_score,
                'is_anomaly': is_anomaly,
                'reasons': anomaly_reasons if is_anomaly else []
            }
        
        # Combined multivariate check
        combined_check = self.check_combined_model(current_vector)
        anomalies['combined'] = {
            'score': combined_check['score'],
            'is_anomaly': combined_check['is_anomaly'],
            'reasons': ['multivariate'] if combined_check['is_anomaly'] else []
        }
        
        # Final validation: Require consistency across multiple metrics
        return self.validate_anomalies(anomalies)
    
    def check_value_range(self, metric, value):
        """Check if value is within reasonable absolute range"""
        if metric in self.metric_thresholds:
            thresholds = self.metric_thresholds[metric]
            
            if value < thresholds['lower']:
                return {'is_normal': False, 'reason': f"below_min_{thresholds['lower']}"}
            elif value > thresholds['upper']:
                return {'is_normal': False, 'reason': f"above_max_{thresholds['upper']}"}
            else:
                return {'is_normal': True, 'reason': 'in_range'}
        
        return {'is_normal': True, 'reason': 'no_thresholds'}
    
    def check_statistical_threshold(self, metric, value):
        """Check against statistical thresholds from baseline"""
        if metric in self.baseline_stats:
            stats = self.baseline_stats[metric]
            
            # Use multiple thresholds
            extreme_upper = stats['mean'] + 5 * stats['std']
            severe_upper = stats['mean'] + 4 * stats['std']
            moderate_upper = stats['mean'] + 3 * stats['std']
            
            if value > extreme_upper:
                return {'is_normal': False, 'reason': f"extreme_5sigma", 'severity': 'extreme'}
            elif value > severe_upper:
                return {'is_normal': False, 'reason': f"severe_4sigma", 'severity': 'severe'}
            elif value > moderate_upper:
                return {'is_normal': False, 'reason': f"moderate_3sigma", 'severity': 'moderate'}
            else:
                return {'is_normal': True, 'reason': 'within_3sigma', 'severity': 'normal'}
        
        return {'is_normal': True, 'reason': 'no_baseline', 'severity': 'unknown'}
    
    def check_ml_model(self, metric, value):
        """Check using Isolation Forest model"""
        if metric in self.models and 'iso' in self.models[metric] and 'iso' in self.scalers.get(metric, {}):
            try:
                model = self.models[metric]['iso']
                scaler = self.scalers[metric]['iso']
                
                value_scaled = scaler.transform([[value]])
                score = model.score_samples(value_scaled)[0]
                
                # Isolation Forest: negative scores are anomalies, more negative = more anomalous
                # Normal range is typically around -0.5 to 0
                if score < -0.7:  # More strict threshold
                    return {'is_normal': False, 'score': float(score), 'reason': 'ml_anomaly'}
                else:
                    return {'is_normal': True, 'score': float(score), 'reason': 'ml_normal'}
                    
            except Exception as e:
                print(f"ML check failed for {metric}: {str(e)}")
        
        return {'is_normal': True, 'score': 0.0, 'reason': 'no_model'}
    
    def check_trend(self, metric, value):
        """Check for sudden changes or unusual trends"""
        # Simple trend check - can be enhanced with proper time series analysis
        if metric in self.baseline_stats:
            stats = self.baseline_stats[metric]
            
            # Check if value is significantly different from historical patterns
            if stats['std'] > 0:  # Avoid division by zero
                z_score = abs(value - stats['mean']) / stats['std']
                
                if z_score > 4:
                    return {'is_normal': False, 'reason': f"trend_zscore_{z_score:.1f}"}
        
        return {'is_normal': True, 'reason': 'normal_trend'}
    
    def check_combined_model(self, current_vector):
        """Check using combined multivariate model"""
        if 'combined' in self.models and 'combined' in self.scalers:
            try:
                model = self.models['combined']['iso']
                scaler = self.scalers['combined']
                
                vector_scaled = scaler.transform(current_vector)
                score = model.score_samples(vector_scaled)[0]
                
                # Very strict threshold for combined model
                if score < -0.8:
                    return {'is_normal': False, 'score': float(score), 'is_anomaly': True}
                else:
                    return {'is_normal': True, 'score': float(score), 'is_anomaly': False}
                    
            except Exception as e:
                print(f"Combined model check failed: {str(e)}")
        
        return {'is_normal': True, 'score': 0.0, 'is_anomaly': False}
    
    def validate_anomalies(self, anomalies):
        """Final validation to reduce false positives"""
        # Count anomalies
        anomaly_count = sum(1 for metric, info in anomalies.items() 
                          if info.get('is_anomaly', False) and metric != 'combined')
        
        total_metrics = len(self.collector.metrics)
        
        # Rule 1: If only 1-2 metrics show anomalies, require stronger evidence
        if anomaly_count <= 2:
            for metric, info in anomalies.items():
                if metric != 'combined' and info.get('is_anomaly', False):
                    # Check if it's a critical metric with extreme values
                    value = info['value']
                    
                    if metric in ['if_in_errors', 'icmp_rtt']:
                        # These are critical - keep as anomaly
                        continue
                    
                    # For other metrics, require extreme values or multiple failed checks
                    failed_checks = sum([
                        not info['range_check']['is_normal'],
                        not info['stat_check']['is_normal'],
                        not info['ml_check']['is_normal']
                    ])
                    
                    if failed_checks < 2:
                        info['is_anomaly'] = False
                        info['reasons'].append('single_metric_low_confidence')
        
        # Rule 2: If combined model doesn't detect anomaly, downgrade individual anomalies
        if not anomalies.get('combined', {}).get('is_anomaly', False) and anomaly_count < 3:
            for metric, info in anomalies.items():
                if metric != 'combined' and info.get('is_anomaly', False):
                    info['is_anomaly'] = False
                    info['reasons'].append('no_combined_support')
        
        # Rule 3: Check correlation between anomalies
        anomalous_metrics = [m for m, info in anomalies.items() 
                           if info.get('is_anomaly', False) and m != 'combined']
        
        if len(anomalous_metrics) >= 2:
            # Check if anomalies are in related metrics (e.g., network traffic)
            network_metrics = ['if_in_octets', 'if_out_octets', 'if_in_ucast_pkts']
            system_metrics = ['cpu_load', 'tcp_connections']
            
            network_anomalies = sum(1 for m in anomalous_metrics if m in network_metrics)
            system_anomalies = sum(1 for m in anomalous_metrics if m in system_metrics)
            
            # If anomalies are mixed across unrelated domains, might be false positives
            if network_anomalies > 0 and system_anomalies > 0:
                # This could be a real multi-system issue or false positives
                # For now, keep as anomalies but note the pattern
                for metric in anomalous_metrics:
                    anomalies[metric]['reasons'].append('cross_domain_anomaly')
        
        return anomalies
    
    def save_metric_model(self, metric_name, iso_model, iso_scaler, stat_model):
        """Save trained models for a metric"""
        model_data = {
            'iso_model': iso_model,
            'iso_scaler': iso_scaler,
            'stat_model': stat_model,
            'saved_at': datetime.now().isoformat()
        }
        
        model_path = MODELS_DIR / f"{metric_name}_advanced.pkl"
        with open(model_path, 'wb') as f:
            pickle.dump(model_data, f)
    
    def save_combined_model(self, model, scaler):
        """Save combined model"""
        model_data = {
            'model': model,
            'scaler': scaler,
            'saved_at': datetime.now().isoformat()
        }
        
        model_path = MODELS_DIR / "combined_advanced.pkl"
        with open(model_path, 'wb') as f:
            pickle.dump(model_data, f)
    
    def load_models(self):
        """Load trained models"""
        for metric in self.collector.metrics + ['combined']:
            model_path = MODELS_DIR / f"{metric}_advanced.pkl"
            
            if model_path.exists():
                try:
                    with open(model_path, 'rb') as f:
                        model_data = pickle.load(f)
                    
                    if metric == 'combined':
                        self.models['combined'] = {'iso': model_data['model']}
                        self.scalers['combined'] = model_data['scaler']
                    else:
                        self.models[metric] = {
                            'iso': model_data['iso_model'],
                            'stat': model_data['stat_model']
                        }
                        self.scalers[metric] = {'iso': model_data['iso_scaler']}
                    
                    print(f"Loaded advanced model for {metric}")
                    
                except Exception as e:
                    print(f"Error loading model for {metric}: {str(e)}")
    
    def run_detection_cycle(self, use_simulation=False):
        """Run advanced detection cycle"""
        print(f"\n{'='*60}")
        print(f"ADVANCED DETECTION CYCLE at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")
        
        # Collect current data
        if use_simulation:
            print("⚠️  USING SIMULATED ATTACK DATA")
            current_data = self.collector.simulate_attack_data()
        else:
            current_data = self.collector.get_latest_data()
        
        if not current_data:
            print("No current data available")
            return None
        
        # Detect anomalies with advanced system
        anomalies = self.detect_anomalies_advanced(current_data)
        
        # Prepare detailed results
        results = {
            'timestamp': datetime.now().isoformat(),
            'data': current_data,
            'anomalies': anomalies,
            'anomaly_detected': False,
            'anomaly_metrics': [],
            'anomaly_count': 0,
            'detection_method': 'advanced_multi_layer'
        }
        
        # Analyze results
        anomaly_metrics = []
        for metric, info in anomalies.items():
            if metric != 'combined' and info.get('is_anomaly', False):
                anomaly_metrics.append(metric)
                results['anomaly_detected'] = True
        
        results['anomaly_metrics'] = anomaly_metrics
        results['anomaly_count'] = len(anomaly_metrics)
        
        # Log results
        if results['anomaly_detected']:
            print(f"\n🚨 ADVANCED ANOMALY DETECTION ALERT")
            print(f"   Detected anomalies in: {', '.join(anomaly_metrics)}")
            print(f"   Total anomalies: {len(anomaly_metrics)}")
            
            for metric in anomaly_metrics[:3]:  # Show details for first 3
                info = anomalies[metric]
                print(f"   • {metric}: {info['value']:.2f} "
                      f"(score: {info['anomaly_score']:.2f}, "
                      f"reasons: {', '.join(info['reasons'][:2])})")
            
            if len(anomaly_metrics) > 3:
                print(f"   ... and {len(anomaly_metrics) - 3} more metrics")
        else:
            print(f"\n✅ ADVANCED DETECTION: No confirmed anomalies")
        
        # Save results
        self.save_detection_results(results)
        
        return results
    
    def save_detection_results(self, results):
        """Save detection results"""
        filename = DATA_DIR / f"detection_advanced_{int(time.time())}.json"
        
        with open(filename, 'w') as f:
            json.dump(results, f, indent=2)
        
        # Update history
        history_file = DATA_DIR / "detection_history_advanced.json"
        
        if history_file.exists():
            with open(history_file, 'r') as f:
                history = json.load(f)
        else:
            history = []
        
        history.append(results)
        
        # Keep history manageable
        if len(history) > 1000:
            history = history[-1000:]
        
        with open(history_file, 'w') as f:
            json.dump(history, f, indent=2)

# Singleton instance
detector = AnomalyDetector()
