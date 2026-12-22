"""
Layer 2: Virtual Gateway (vGW) Zone Router.
Maps CSRL lab devices, IPs, and sensor IDs to logical Virtual Gateways:
  - vGW-1: Field Wi-Fi Sensors (Arduinos, ESP32s, pH/TDS sensors) -> pairs with physical Edge Pi 192.168.0.30 in FL
  - vGW-2: Edge Compute / Vision / OPC-UA (hydro-vision-01 .30, opcua_bridge, om2m)
  - vGW-3: Core Broker / Infrastructure / Digital Twin (192.168.0.21 Kafka/MQTT/Ontop, .10/.11 gateway/switch)
"""

from typing import Dict

DEVICE_TO_VGW: Dict[str, str] = {
    # Field Wi-Fi IoT devices observed on CSRL Omada
    "192.168.0.16": "vGW-1",
    "192.168.0.23": "vGW-1",
    "192.168.0.47": "vGW-1",
    "192.168.0.48": "vGW-1",
    "192.168.0.49": "vGW-1",
    "192.168.0.50": "vGW-1",
    "192.168.0.51": "vGW-1",
    "192.168.0.53": "vGW-1",
    # Edge Pi / Vision / Bridges
    "192.168.0.30": "vGW-2",
    "hydro-vision-01": "vGW-2",
    "opcua_bridge": "vGW-2",
    "om2m": "vGW-2",
    # Core Server & Network Infrastructure
    "192.168.0.21": "vGW-3",
    "cse-dept-hp": "vGW-3",
    "192.168.0.10": "vGW-3",
    "192.168.0.11": "vGW-3",
    "192.168.0.25": "vGW-3",
}


# [Class] VirtualGatewayRouter: defines component state and methods
class VirtualGatewayRouter:
    """Assigns each device IP, station ID, or protocol to its logical Virtual Gateway (vGW-1/2/3)."""
    # [Function] assign_vgw: handles assign vgw
    def assign_vgw(self, source_id: str = "", protocol: str = "") -> str:
        """Looks up exact device/IP match first, then falls back to keyword and protocol heuristics."""
        key = (source_id or "").strip().lower()
        # Check: if key in DEVICE_TO_VGW
        if key in DEVICE_TO_VGW:
            return DEVICE_TO_VGW[key]
        # Check: if any((tok in key for tok in ('ph_sensor', 'tds_sensor', 'arduino', 'esp32', ...
        if any(tok in key for tok in ("ph_sensor", "tds_sensor", "arduino", "esp32", "wiz_")):
            return "vGW-1"
        # Check: if any((tok in key for tok in ('hydro', 'vision', 'opcua', 'om2m')))
        if any(tok in key for tok in ("hydro", "vision", "opcua", "om2m")):
            return "vGW-2"
        # Check: if protocol.upper() == 'COAP'
        if protocol.upper() == "COAP":
            return "vGW-1"
        return "vGW-3"
