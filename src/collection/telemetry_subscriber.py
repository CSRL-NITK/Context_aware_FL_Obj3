"""
Application Telemetry Subscriber.
Subscribes to authorized MQTT broker topics and writes timestamped JSONL records.
"""

import json
import os
import time
import threading
import paho.mqtt.client as mqtt

class TelemetrySubscriber:
    """Subscribes to live MQTT telemetry topics and logs JSON events for alignment."""
    def __init__(self, output_file: str, host: str = "127.0.0.1", port: int = 1883, topic: str = "testbed/water/#"):
        """Initialize TelemetrySubscriber state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.output_file = output_file
        self.host = host
        self.port = port
        self.topic = topic
        self.file_handle = None
        self.client = None
        self.message_count = 0
        self.lock = threading.Lock()

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        """Execute TelemetrySubscriber._on_connect (client, userdata, flags, rc, properties) — handles on connect. Internal helper / entry point."""
        if rc == 0:
            print(f"[SUBSCRIBER] Connected to broker {self.host}:{self.port}. Subscribing to '{self.topic}'...")
            client.subscribe(self.topic, qos=1)
        else:
            print(f"[SUBSCRIBER ERROR] Broker connection failed with code {rc}")

    def _on_message(self, client, userdata, msg):
        """Execute TelemetrySubscriber._on_message (client, userdata, msg) — handles on message. Internal helper / entry point."""
        now = time.time()
        try:
            payload_str = msg.payload.decode("utf-8")
            data = json.loads(payload_str)
        except Exception:
            data = {"raw_payload": msg.payload.hex()}

        record = {
            "ingest_timestamp": now,
            "topic": msg.topic,
            "payload_bytes": len(msg.payload),
            "telemetry": data
        }

        with self.lock:
            if self.file_handle and not self.file_handle.closed:
                self.file_handle.write(json.dumps(record) + "\n")
                self.file_handle.flush()
                self.message_count += 1

    def start(self):
        """Start the background worker/listener thread. Called by: collection/orchestrator.py, live_detector_daemon.py, testbed_emitter/multi_proto_publisher.py."""
        os.makedirs(os.path.dirname(self.output_file), exist_ok=True)
        self.file_handle = open(self.output_file, "a", encoding="utf-8")
        self.client = mqtt.Client(client_id="telemetry_ingest_collector", callback_api_version=mqtt.CallbackAPIVersion.VERSION2)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

        try:
            self.client.connect(self.host, self.port, keepalive=60)
            self.client.loop_start()
        except Exception as e:
            print(f"[SUBSCRIBER ERROR] Could not start MQTT subscriber: {e}")

    def stop(self):
        """Signal the background worker/listener to stop cleanly. Called by: collection/orchestrator.py, testbed_emitter/multi_proto_publisher.py."""
        print(f"[SUBSCRIBER] Stopping subscriber. Total records logged: {self.message_count}")
        if self.client:
            self.client.loop_stop()
            self.client.disconnect()
        with self.lock:
            if self.file_handle and not self.file_handle.closed:
                self.file_handle.close()
