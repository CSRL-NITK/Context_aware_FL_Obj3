"""
Authoritative Registry of Whole CSRL Testbeds (from Objective 1 / Digital_twin_dev_11.topologies).
Covers both data-sending sensors AND actuation endpoints for every testbed.
"""

LIVE_TESTBEDS = [
    {"testbed_id": "TOPO_1",  "topology_id": 1,  "name": "Star Topology (Water)",       "telemetry_id": "topo-1 / MQTT+TB",   "ip": "192.168.0.49", "vgw_id": "vGW-1", "protocol": "MQTT"},
    {"testbed_id": "TOPO_5",  "topology_id": 5,  "name": "Line Topology (Water)",       "telemetry_id": "topo-5 / MQTT+TB",   "ip": "192.168.0.23", "vgw_id": "vGW-1", "protocol": "MQTT"},
    {"testbed_id": "TOPO_6",  "topology_id": 6,  "name": "Bus Topology (Water)",        "telemetry_id": "topo-6 / MQTT+TB",   "ip": "192.168.0.50", "vgw_id": "vGW-1", "protocol": "MQTT"},
    {"testbed_id": "TOPO_12", "topology_id": 12, "name": "Hydroponic Testbed",          "telemetry_id": "topo-12 / Pi+Switch", "ip": "192.168.0.30", "vgw_id": "vGW-2", "protocol": "OPCUA"},
    {"testbed_id": "TOPO_14", "topology_id": 14, "name": "Smart Garden (Solar)",        "telemetry_id": "topo-14 / OM2M+TB",  "ip": "192.168.0.51", "vgw_id": "vGW-1", "protocol": "HTTP"},
    {"testbed_id": "TOPO_15", "topology_id": 15, "name": "Outdoor Air Quality 1",       "telemetry_id": "topo-15 / OM2M+KG",  "ip": "192.168.0.47", "vgw_id": "vGW-1", "protocol": "MQTT"},
    {"testbed_id": "TOPO_16", "topology_id": 16, "name": "Outdoor Air Quality 2",       "telemetry_id": "topo-16 / OM2M+KG",  "ip": "192.168.0.48", "vgw_id": "vGW-1", "protocol": "MQTT"},
    {"testbed_id": "TOPO_17", "topology_id": 17, "name": "Indoor Air Quality 1",        "telemetry_id": "topo-17 / OPC-UA",   "ip": "192.168.0.52", "vgw_id": "vGW-2", "protocol": "OPCUA"},
    {"testbed_id": "TOPO_18", "topology_id": 18, "name": "Indoor Air Quality 2 (Pod)",  "telemetry_id": "topo-18 / ServerPod","ip": "192.168.0.21", "vgw_id": "vGW-3", "protocol": "MQTT"},
]
