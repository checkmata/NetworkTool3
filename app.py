from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import threading
import time  # ADDED: Import time module
import json
from datetime import datetime, timedelta
import schedule

from config import DETECTION_HISTORY, FLASK_CONFIG
from detector import AnomalyDetector
from collector import RRDCollector

# Initialize Flask app
app = Flask(__name__, 
            template_folder='templates',
            static_folder='static')
app.config['SECRET_KEY'] = FLASK_CONFIG['secret_key']

# FIX: Remove allow_unsafe_werkzeug parameter
socketio = SocketIO(app, async_mode='threading')

# Initialize components
detector = AnomalyDetector()
collector = RRDCollector()

# Global state
latest_results = {}
anomaly_history = []
detection_running = False
use_simulation = False
operation_lock = threading.Lock()

@app.route('/')
def index():
    """Render the main dashboard"""
    return render_template('index.html')

@app.route('/api/metrics/historical')
def get_historical_metrics():
    """Get historical metrics data"""
    hours = request.args.get('hours', type=int) if 'hours' in request.args else 24
    if not isinstance(hours, int) or not 1 <= hours <= 168:
        return jsonify(success=False, error='hours must be an integer from 1 to 168'), 400
    
    try:
        with operation_lock:
            data = collector.collect_all_metrics(hours_back=hours)
        return jsonify({
            'success': True,
            'data': data,
            'timestamp': datetime.now().isoformat()
        })
    except Exception:
        app.logger.exception('Dashboard request failed')
        return jsonify(success=False, error='Dashboard request failed'), 500

@app.route('/api/metrics/current')
def get_current_metrics():
    """Get current metrics"""
    try:
        if use_simulation:
            data = collector.simulate_attack_data()
        else:
            data = collector.get_latest_data()
        
        return jsonify({
            'success': True,
            'data': data,
            'timestamp': datetime.now().isoformat(),
            'using_simulation': use_simulation
        })
    except Exception:
        app.logger.exception('Dashboard request failed')
        return jsonify(success=False, error='Dashboard request failed'), 500

@app.route('/api/anomalies/detect')
def detect_anomalies():
    """Trigger anomaly detection manually"""
    try:
        with operation_lock:
            results = detector.run_detection_cycle(use_simulation=use_simulation)
        
        if results:
            global latest_results
            latest_results = results
            
            # Broadcast via WebSocket
            socketio.emit('anomaly_update', results)
            
            return jsonify({
                'success': True,
                'results': results
            })
        else:
            return jsonify({
                'success': False,
                'error': 'Detection failed'
            }), 500
            
    except Exception:
        app.logger.exception('Dashboard request failed')
        return jsonify(success=False, error='Dashboard request failed'), 500

@app.route('/api/anomalies/history')
def get_anomaly_history():
    """Get anomaly detection history"""
    try:
        history_file = DETECTION_HISTORY
        
        if history_file.exists():
            with open(history_file, 'r') as f:
                history = json.load(f)
        else:
            history = []
        
        return jsonify({
            'success': True,
            'history': history[-100:],  # Last 100 entries
            'total': len(history)
        })
    except Exception:
        app.logger.exception('Dashboard request failed')
        return jsonify(success=False, error='Dashboard request failed'), 500

@app.route('/api/models/train', methods=['POST'])
def train_models():
    """Train new anomaly detection models"""
    try:
        with operation_lock:
            success = detector.train_models()
        
        return jsonify({
            'success': success,
            'message': 'Models trained successfully' if success else 'Training failed'
        })
    except Exception:
        app.logger.exception('Dashboard request failed')
        return jsonify(success=False, error='Dashboard request failed'), 500

@app.route('/api/settings/simulation', methods=['POST'])
def toggle_simulation():
    """Toggle attack simulation mode"""
    global use_simulation
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('enabled'), bool):
        return jsonify(success=False, error='enabled must be a JSON boolean'), 400
    use_simulation = data['enabled']
    
    return jsonify({
        'success': True,
        'simulation_enabled': use_simulation
    })

@app.route('/api/system/status')
def get_system_status():
    """Get system status"""
    return jsonify({
        'success': True,
        'status': {
            'detection_running': detection_running,
            'simulation_enabled': use_simulation,
            'models_trained': len(detector.models) > 0,
            'last_update': datetime.now().isoformat(),
            'metrics_available': list(collector.metrics)
        }
    })

# WebSocket events
@socketio.on('connect')
def handle_connect():
    print(f"Client connected: {request.sid}")
    emit('connected', {'message': 'Connected to anomaly detection dashboard'})

@socketio.on('disconnect')
def handle_disconnect():
    print(f"Client disconnected: {request.sid}")

@socketio.on('request_update')
def handle_request_update():
    """Client requests latest data"""
    if latest_results:
        emit('anomaly_update', latest_results)

# Background scheduler
def run_detection_job():
    """Background job to run detection every 5 minutes"""
    global latest_results, detection_running
    
    if detection_running:
        return
    
    detection_running = True
    try:
        with operation_lock:
            results = detector.run_detection_cycle(use_simulation=use_simulation)
        
        if results:
            latest_results = results
            socketio.emit('anomaly_update', results)
            
            # Store in history if anomaly detected
            if results.get('anomaly_detected', False):
                global anomaly_history
                anomaly_history.append(results)
                
                # Keep only last 50 anomalies
                if len(anomaly_history) > 50:
                    anomaly_history = anomaly_history[-50:]
                    
    except Exception as e:
        print(f"Error in detection job: {str(e)}")
    finally:
        detection_running = False

def scheduler_thread():
    """Run scheduled jobs in background thread"""
    # Schedule detection every 5 minutes
    schedule.every(5).minutes.do(run_detection_job)
    
    # Initial model training
    print("Training initial models...")
    with operation_lock:
        detector.train_models()
    
    # Run initial detection
    run_detection_job()
    
    print("Scheduler started. Detection will run every 5 minutes.")
    
    while True:
        schedule.run_pending()
        time.sleep(1)

# Start background scheduler
def start_scheduler():
    thread = threading.Thread(target=scheduler_thread, daemon=True)
    thread.start()
    return thread

# REMOVED the patched methods from app.py - they should only be in collector.py

if __name__ == '__main__':
    print("Starting OpenNMS Anomaly Detection Dashboard...")
    print(f"Dashboard will be available at: http://{FLASK_CONFIG['host']}:{FLASK_CONFIG['port']}")
    
    # Start background scheduler
    start_scheduler()
    
    # FIX: Run without allow_unsafe_werkzeug parameter
    socketio.run(
        app,
        host=FLASK_CONFIG['host'],
        port=FLASK_CONFIG['port'],
        debug=FLASK_CONFIG['debug'],
        use_reloader=False,
        allow_unsafe_werkzeug=True
    )
