"""
Passive Network Packet Sniffer (Layer 1).
Wraps tcpdump with targeted Berkeley Packet Filters (BPF) for IoT/IIoT testbed
ports plus L2 ARP and DNS visibility.
"""

import subprocess
import os
import signal
import time

DEFAULT_BPF = (
    "arp or port 53 or tcp port 1883 or udp port 5683 "
    "or tcp port 8000 or tcp port 8081 or tcp port 8090 or tcp port 9092"
)


class PacketSniffer:
    """Captures raw network packets on the target interface into PCAP using tcpdump."""
    def __init__(self, output_pcap: str, interface: str = "lo", bpf_filter: str = None):
        self.output_pcap = output_pcap
        self.interface = interface
        self.bpf_filter = bpf_filter or DEFAULT_BPF
        self.proc = None

    def start(self):
        os.makedirs(os.path.dirname(self.output_pcap), exist_ok=True)
        cmd = [
            "tcpdump",
            "-i", self.interface,
            "-nn",
            "-s", "0",
            "-w", self.output_pcap,
            self.bpf_filter,
        ]
        print(f"[SNIFFER] Starting tcpdump on interface '{self.interface}'...")
        print(f"[SNIFFER] Filter: {self.bpf_filter}")
        print(f"[SNIFFER] Target PCAP: {self.output_pcap}")

        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=os.setsid,
        )
        time.sleep(0.5)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            print("[SNIFFER] Stopping tcpdump capture...")
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGINT)
                self.proc.wait(timeout=5)
            except Exception as e:
                print(f"[SNIFFER] Forced termination: {e}")
                self.proc.kill()

        if os.path.exists(self.output_pcap):
            size_kb = os.path.getsize(self.output_pcap) / 1024.0
            print(f"[SNIFFER] Captured PCAP successfully: {size_kb:.2f} KB")
        else:
            print("[SNIFFER WARNING] Output PCAP was not created!")
