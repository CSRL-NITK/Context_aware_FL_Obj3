"""
Smart Water Physical Sensor Simulator.
Models physical sensor behaviors grounded in Objective 1 domain ontologies (SOSA/SSN).
"""

import time
import random
import yaml
import os
from typing import Dict, Any, List

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "configs", "testbed_config.yaml")

# [Class] WaterSensorNode: defines component state and methods
class WaterSensorNode:
    """Simulates physical water quality sensor readings (pH, TDS, temperature) with optional fault injection."""
    # [Function] __init__: handles init  
    def __init__(self, device_cfg: Dict[str, Any]):
        """Initialize WaterSensorNode state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.device_id = device_cfg["id"]
        self.metric = device_cfg["metric"]
        self.unit = device_cfg["unit"]
        self.protocol = device_cfg["protocol"]
        self.mean = device_cfg["nominal_mean"]
        self.std = device_cfg["nominal_std"]
        self.stage = device_cfg["stage"]
        self.role = device_cfg["role"]

    # [Function] sample_reading: handles sample reading
    def sample_reading(self) -> Dict[str, Any]:
        """Generates a reading with Gaussian stochastic noise within nominal bounds."""
        val = random.gauss(self.mean, self.std)
        # Rounding appropriate for the metric
        if self.unit == "pH":
            val = round(val, 2)
        # Else-if: if self.unit == 'C'
        elif self.unit == "C":
            val = round(val, 1)
        # Else-if: if self.unit == 'NTU'
        elif self.unit == "NTU":
            val = round(val, 2)
        else:
            val = round(val, 1)

        return {
            "device_id": self.device_id,
            "metric": self.metric,
            "value": val,
            "unit": self.unit,
            "protocol": self.protocol,
            "stage": self.stage,
            "role": self.role,
            "timestamp": time.time(),
            "status": "HEALTHY"
        }

# [Function] load_sensor_fleet: handles load sensor fleet
def load_sensor_fleet(config_file: str = CONFIG_PATH) -> List[WaterSensorNode]:
    """Execute load_sensor_fleet (config_file) — handles load sensor fleet. Called by: testbed_emitter/multi_proto_publisher.py."""
    with open(config_file, "r") as f:
        cfg = yaml.safe_load(f)
    return [WaterSensorNode(d) for d in cfg["devices"]]

# Check: if __name__ == '__main__'
if __name__ == "__main__":
    fleet = load_sensor_fleet()
    print(f"Loaded {len(fleet)} sensor nodes.")
    for sensor in fleet:
        print(sensor.sample_reading())
