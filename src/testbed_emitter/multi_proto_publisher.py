"""
Multi-Protocol Testbed Publisher.
Emits telemetry concurrently over MQTT (1883), CoAP/UDP (5683), and HTTP/REST (8000).
Includes a lightweight embedded HTTP receiver to guarantee bidirectional TCP exchanges.
"""

import socket
import threading
import time
import json
import yaml
import os
import requests
import paho.mqtt.client as mqtt
from http.server import HTTPServer, BaseHTTPRequestHandler
from .water_sensor_nodes import load_sensor_fleet, WaterSensorNode

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "configs", "testbed_config.yaml")

# --- Lightweight HTTP Mock Server for Port 8000 ---
class TelemetryHTTPHandler(BaseHTTPRequestHandler):
    """TelemetryHTTPHandler component in testbed_emitter/multi_proto_publisher.py. Internal helper / entry point."""
    # [Function] do_POST: handles do POST
    def do_POST(self):
        """Handle HTTP POST requests and dispatch JSON payloads. Internal helper / entry point."""
        content_len = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_len)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status": "ACK", "received": true}')

    # [Function] log_message: handles log message
    def log_message(self, format, *args):
        # Silent HTTP server logging to avoid terminal clutter
        """Suppress default BaseHTTPRequestHandler stderr request logging. Internal helper / entry point."""
        pass

# [Function] run_http_server: handles run http server
def run_http_server(host: str, port: int, stop_event: threading.Event):
    """Execute run_http_server (host, port, stop_event) — handles run http server. Internal helper / entry point."""
    server = HTTPServer((host, port), TelemetryHTTPHandler)
    server.timeout = 0.5
    while not stop_event.is_set():
        server.handle_request()
    server.server_close()

# --- Multi-Protocol Traffic Generator ---
class MultiProtocolPublisher:
    """Publishes simulated water sensor telemetry over MQTT, HTTP, and CoAP."""
    # [Function] __init__: handles init  
    def __init__(self, config_file: str = CONFIG_PATH):
        """Initialize MultiProtocolPublisher state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        with open(config_file, "r") as f:
            self.cfg = yaml.safe_load(f)

        self.sensors = load_sensor_fleet(config_file)
        self.stop_event = threading.Event()
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        
        # MQTT Client setup
        self.mqtt_client = mqtt.Client(client_id="water_testbed_emitter", callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
        mqtt_cfg = self.cfg["protocols"]["mqtt"]
        try:
            self.mqtt_client.connect(mqtt_cfg["host"], mqtt_cfg["port"], keepalive=60)
            self.mqtt_client.loop_start()
            self.mqtt_connected = True
        except Exception as e:
            print(f"[EMITTER WARNING] MQTT connection failed: {e}")
            self.mqtt_connected = False

    # [Function] emit_coap_packet: handles emit coap packet
    def emit_coap_packet(self, payload: dict):
        """Constructs and sends a synthetic CoAP Confirmable POST header over UDP."""
        coap_cfg = self.cfg["protocols"]["coap"]
        # Basic CoAP header: Version 1, Type CON (0), Token length 0, Code POST (0.02 = 0x02), Message ID
        msg_id = random_id = int(time.time() * 1000) % 65535
        coap_header = bytes([0x40, 0x02, (msg_id >> 8) & 0xFF, msg_id & 0xFF])
        # Option: Uri-Path "telemetry" (Option Delta 11, length 9: 0xb9, then b'telemetry')
        opt_uri = bytes([0xB9]) + b"telemetry"
        payload_marker = bytes([0xFF])
        raw_payload = json.dumps(payload).encode("utf-8")
        packet = coap_header + opt_uri + payload_marker + raw_payload

        self.udp_sock.sendto(packet, (coap_cfg["host"], coap_cfg["port"]))

    # [Function] emit_mqtt_packet: handles emit mqtt packet
    def emit_mqtt_packet(self, payload: dict):
        """Execute MultiProtocolPublisher.emit_mqtt_packet (payload) — handles emit mqtt packet. Internal helper / entry point."""
        # Check: if not self.mqtt_connected
        if not self.mqtt_connected:
            return
        topic = f"{self.cfg['protocols']['mqtt']['base_topic']}/{payload['stage']}/{payload['device_id']}"
        self.mqtt_client.publish(topic, json.dumps(payload), qos=1)

    # [Function] emit_http_packet: handles emit http packet
    def emit_http_packet(self, payload: dict):
        """Execute MultiProtocolPublisher.emit_http_packet (payload) — handles emit http packet. Internal helper / entry point."""
        http_cfg = self.cfg["protocols"]["http"]
        url = f"http://{http_cfg['host']}:{http_cfg['port']}{http_cfg['endpoint']}"
        try:
            requests.post(url, json=payload, timeout=0.5)
        except Exception:
            pass

    # [Function] run_loop: handles run loop
    def run_loop(self, interval_sec: float = 1.0):
        """Execute MultiProtocolPublisher.run_loop (interval_sec) — handles run loop. Internal helper / entry point."""
        print(f"[EMITTER] Starting multi-protocol emission across {len(self.sensors)} sensors...")
        
        # Start embedded HTTP receiver
        http_cfg = self.cfg["protocols"]["http"]
        http_thread = threading.Thread(
            target=run_http_server,
            args=(http_cfg["host"], http_cfg["port"], self.stop_event),
            daemon=True
        )
        http_thread.start()

        try:
            while not self.stop_event.is_set():
                for sensor in self.sensors:
                    reading = sensor.sample_reading()
                    proto = reading["protocol"]
                    # Check: if proto == 'MQTT'
                    if proto == "MQTT":
                        self.emit_mqtt_packet(reading)
                    # Else-if: if proto == 'CoAP'
                    elif proto == "CoAP":
                        self.emit_coap_packet(reading)
                    # Else-if: if proto == 'HTTP'
                    elif proto == "HTTP":
                        self.emit_http_packet(reading)
                time.sleep(interval_sec)
        finally:
            self.stop()

    # [Function] stop: handles stop
    def stop(self):
        """Signal the background worker/listener to stop cleanly. Called by: collection/orchestrator.py."""
        self.stop_event.set()
        # Check: if self.mqtt_connected
        if self.mqtt_connected:
            self.mqtt_client.loop_stop()
            self.mqtt_client.disconnect()
        self.udp_sock.close()
        print("[EMITTER] Stopped.")

# Check: if __name__ == '__main__'
if __name__ == "__main__":
    pub = MultiProtocolPublisher()
    try:
        pub.run_loop(1.0)
    except KeyboardInterrupt:
        pub.stop()
