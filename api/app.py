from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO
import threading
import time
import sys
import os


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from capture.sniffer import start_sniffing, packet_queue
from detection.rules import run_rules
from detection.ml_model import load_model, predict

app = Flask(__name__,
            template_folder='../frontend',
            static_folder='../frontend',
            static_url_path='/static')
app.config['SECRET_KEY'] = 'dns-detector-secret'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')


stats = {
    'total_packets': 0,
    'tunnel_count':  0,
    'legit_count':   0,
    'suspect_count': 0,
    'recent_alerts': [],  
    'recent_packets': [],  
}

ALERT_LIMIT  = 20
PACKET_LIMIT = 50


def process_packets():
    """
    Background thread: reads from the sniffer queue,
    runs rules + ML, updates stats, emits to connected browsers.
    """
    while True:
        try:
            
            pkt = packet_queue.get(timeout=1)
        except Exception:
            continue

        
        rule_output = run_rules(pkt)

        
        ml_result = predict(rule_output)

        
        result = {
            **pkt,              
            **rule_output,       
            **ml_result,        
        }

        
        stats['total_packets'] += 1
        if ml_result['ml_label'] == 'Tunneling':
            stats['tunnel_count'] += 1
        elif ml_result['ml_label'] == 'Suspicious':
            stats['suspect_count'] += 1
        else:
            stats['legit_count'] += 1

        
        stats['recent_packets'].insert(0, result)
        stats['recent_packets'] = stats['recent_packets'][:PACKET_LIMIT]

       
        if result['rule_flagged'] or ml_result['ml_score'] > 0.75:
            severity = 'critical' if ml_result['ml_score'] > 0.75 else 'warning'
            alert = {
                'severity': severity,
                'domain':   pkt['domain'],
                'src_ip':   pkt['src_ip'],
                'reason':   ', '.join(result['flags']) or ml_result['ml_label'],
                'time':     pkt['timestamp'],
                'ml_score': ml_result['ml_score'],
            }
            stats['recent_alerts'].insert(0, alert)
            stats['recent_alerts'] = stats['recent_alerts'][:ALERT_LIMIT]

        
        socketio.emit('packet', result)
        if result['rule_flagged'] or ml_result['ml_score'] > 0.75:
            socketio.emit('alert', alert)


# Routes

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/alerts')
def alerts():
    return render_template('alerts.html')

@app.route('/graph')
def graph():
    return render_template('graph.html')

@app.route('/api/stats')
def get_stats():
    return jsonify(stats)

# SocketIO events

@socketio.on('connect')
def on_connect():
    print("[+] Dashboard client connected")
    
    socketio.emit('stats', stats)

@socketio.on('disconnect')
def on_disconnect():
    print("[-] Dashboard client disconnected")


#  Startup 

if __name__ == '__main__':
    print("[*] Loading ML model...")
    load_model()

    print("[*] Starting packet sniffer...")
    
    start_sniffing(interface="\\Device\\NPF_{8E5F000C-BAF3-4F90-80AF-A7AB3EA431AC}")# starts in background thread
    

    print("[*] Starting packet processor...")
    proc_thread = threading.Thread(target=process_packets, daemon=True)
    proc_thread.start()

    print("[*] Starting Flask server on http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)