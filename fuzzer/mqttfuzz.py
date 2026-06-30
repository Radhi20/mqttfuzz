#!/usr/bin/env python3
"""
MQTTfuzz - IoT Protocol Fuzzer
Target: MQTT v3.1.1 (RFC 7252 / OASIS spec)
Method: Generation-based + Mutation-based fuzzing over raw TCP

Author: Hamouda Mohamed Radhi
"""

import socket
import struct
import random
import time
import logging
import json
import argparse
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import Optional

# ─── Logging Setup ────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("fuzzer.log"),
    ]
)
log = logging.getLogger("mqttfuzz")

# ─── MQTT Constants ───────────────────────────────────────────────────────────

# Packet types (4-bit field in fixed header)
MQTT_CONNECT     = 0x10
MQTT_CONNACK     = 0x20
MQTT_PUBLISH     = 0x30
MQTT_SUBSCRIBE   = 0x82
MQTT_SUBACK      = 0x90
MQTT_PINGREQ     = 0xC0
MQTT_PINGRESP    = 0xD0
MQTT_DISCONNECT  = 0xE0

MQTT_PROTOCOL_NAME = b"MQTT"
MQTT_VERSION_311   = 0x04

# ─── Data Classes ─────────────────────────────────────────────────────────────

@dataclass
class FuzzCase:
    id: int
    category: str
    description: str
    payload: bytes
    timestamp: str = ""
    response: Optional[str] = None
    anomaly: bool = False
    anomaly_reason: str = ""

    def to_dict(self):
        d = asdict(self)
        d["payload"] = self.payload.hex()
        return d

# ─── MQTT Packet Builders ─────────────────────────────────────────────────────

def encode_remaining_length(length: int) -> bytes:
    """Encode variable-length field as per MQTT spec."""
    encoded = b""
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        encoded += bytes([byte])
        if length == 0:
            break
    return encoded

def build_connect(client_id: bytes = b"mqttfuzz", keepalive: int = 60) -> bytes:
    """Build a valid MQTT CONNECT packet."""
    protocol_name = b"\x00\x04MQTT"
    protocol_level = bytes([MQTT_VERSION_311])
    connect_flags = bytes([0x02])  # Clean session
    keepalive_bytes = struct.pack("!H", keepalive)
    client_id_field = struct.pack("!H", len(client_id)) + client_id

    payload = protocol_name + protocol_level + connect_flags + keepalive_bytes + client_id_field
    fixed_header = bytes([MQTT_CONNECT]) + encode_remaining_length(len(payload))
    return fixed_header + payload

def build_publish(topic: bytes, message: bytes, qos: int = 0) -> bytes:
    """Build a MQTT PUBLISH packet."""
    topic_field = struct.pack("!H", len(topic)) + topic
    payload = topic_field + message
    flags = MQTT_PUBLISH | (qos << 1)
    fixed_header = bytes([flags]) + encode_remaining_length(len(payload))
    return fixed_header + payload

def build_subscribe(topic: bytes, qos: int = 0) -> bytes:
    """Build a MQTT SUBSCRIBE packet."""
    packet_id = struct.pack("!H", random.randint(1, 65535))
    topic_field = struct.pack("!H", len(topic)) + topic + bytes([qos])
    payload = packet_id + topic_field
    fixed_header = bytes([MQTT_SUBSCRIBE]) + encode_remaining_length(len(payload))
    return fixed_header + payload

# ─── Fuzz Case Generators ─────────────────────────────────────────────────────

class MQTTFuzzGenerator:
    def __init__(self):
        self.case_id = 0

    def _new_case(self, category: str, description: str, payload: bytes) -> FuzzCase:
        self.case_id += 1
        return FuzzCase(
            id=self.case_id,
            category=category,
            description=description,
            payload=payload,
            timestamp=datetime.now().isoformat()
        )

    # --- Category 1: Malformed Fixed Header ---

    def fuzz_invalid_packet_type(self):
        """Use reserved/invalid packet type values."""
        cases = []
        for ptype in [0x00, 0xF0, 0xFF, 0x01, 0x0F]:
            payload = bytes([ptype, 0x00])
            cases.append(self._new_case(
                "malformed_header",
                f"Invalid packet type: 0x{ptype:02X}",
                payload
            ))
        return cases

    def fuzz_remaining_length_overflow(self):
        """Send remaining length claiming huge payload."""
        cases = []
        # Claim 256MB remaining but send nothing
        payload = bytes([MQTT_CONNECT, 0xFF, 0xFF, 0xFF, 0x7F])
        cases.append(self._new_case(
            "malformed_header",
            "Remaining length overflow (claims 256MB)",
            payload
        ))
        # Malformed multibyte encoding (continuation bit never cleared)
        payload = bytes([MQTT_CONNECT, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        cases.append(self._new_case(
            "malformed_header",
            "Remaining length: continuation bit never cleared",
            payload
        ))
        return cases

    def fuzz_empty_packet(self):
        """Send empty or near-empty packets."""
        cases = []
        for data in [b"", b"\x00", b"\x10"]:
            cases.append(self._new_case("malformed_header", f"Empty/truncated packet: {data.hex()}", data))
        return cases

    # --- Category 2: CONNECT Packet Fuzzing ---

    def fuzz_connect_oversized_client_id(self):
        """Client ID exceeding 23 chars (spec recommends max, brokers may enforce)."""
        cases = []
        for size in [24, 100, 1000, 65535]:
            client_id = b"A" * size
            pkt = build_connect(client_id=client_id)
            cases.append(self._new_case(
                "connect_fuzzing",
                f"Oversized client ID ({size} bytes)",
                pkt
            ))
        return cases

    def fuzz_connect_invalid_protocol_version(self):
        """Use non-standard MQTT protocol versions."""
        cases = []
        for version in [0x00, 0x01, 0x03, 0x05, 0xFF]:
            protocol_name = b"\x00\x04MQTT"
            connect_flags = bytes([0x02])
            keepalive = struct.pack("!H", 60)
            client_id = b"\x00\x08mqttfuzz"
            payload = protocol_name + bytes([version]) + connect_flags + keepalive + client_id
            fixed_header = bytes([MQTT_CONNECT]) + encode_remaining_length(len(payload))
            cases.append(self._new_case(
                "connect_fuzzing",
                f"Invalid protocol version: 0x{version:02X}",
                fixed_header + payload
            ))
        return cases

    def fuzz_connect_invalid_flags(self):
        """Set reserved/invalid connect flags."""
        cases = []
        for flags in [0x01, 0xFF, 0x80, 0x40]:
            protocol_name = b"\x00\x04MQTT"
            keepalive = struct.pack("!H", 60)
            client_id = b"\x00\x08mqttfuzz"
            payload = protocol_name + bytes([MQTT_VERSION_311]) + bytes([flags]) + keepalive + client_id
            fixed_header = bytes([MQTT_CONNECT]) + encode_remaining_length(len(payload))
            cases.append(self._new_case(
                "connect_fuzzing",
                f"Invalid connect flags: 0x{flags:02X}",
                fixed_header + payload
            ))
        return cases

    # --- Category 3: PUBLISH Topic Fuzzing ---

    def fuzz_publish_topic_injection(self):
        """Topic string injection attempts."""
        cases = []
        topics = [
            b"#",                          # Wildcard — only valid in SUBSCRIBE
            b"+",                          # Single-level wildcard
            b"../../../etc/passwd",        # Path traversal
            b"$SYS/broker/uptime",         # Broker internal topic
            b"\x00\x00",                   # Null bytes
            b"a" * 65535,                  # Max topic length
            b"topic\x00injected",          # Null byte injection
            b"' OR '1'='1",               # SQL injection attempt
        ]
        for topic in topics:
            pkt = build_publish(topic=topic, message=b"fuzz")
            cases.append(self._new_case(
                "publish_topic",
                f"Topic injection: {topic[:40]}",
                pkt
            ))
        return cases

    def fuzz_publish_oversized_payload(self):
        """Send large PUBLISH payloads."""
        cases = []
        for size in [1024, 65535, 131072]:
            pkt = build_publish(topic=b"fuzz/test", message=b"X" * size)
            cases.append(self._new_case(
                "publish_payload",
                f"Oversized payload ({size} bytes)",
                pkt
            ))
        return cases

    def fuzz_publish_invalid_qos(self):
        """Invalid QoS values in PUBLISH."""
        cases = []
        for qos in [3, 4, 7, 0xFF]:
            topic_field = struct.pack("!H", 10) + b"fuzz/test"
            payload = topic_field + b"message"
            flags = MQTT_PUBLISH | (qos << 1)
            fixed_header = bytes([flags & 0xFF]) + encode_remaining_length(len(payload))
            cases.append(self._new_case(
                "publish_qos",
                f"Invalid QoS value: {qos}",
                fixed_header + payload
            ))
        return cases

    # --- Category 4: Random Mutation ---

    def fuzz_random_mutation(self, base_packet: bytes, n: int = 10):
        """Bit-flip and byte substitution on a valid packet."""
        cases = []
        for i in range(n):
            mutated = bytearray(base_packet)
            # Random byte flip
            idx = random.randint(0, len(mutated) - 1)
            mutated[idx] = random.randint(0, 255)
            cases.append(self._new_case(
                "random_mutation",
                f"Mutated CONNECT at byte {idx}",
                bytes(mutated)
            ))
        return cases

    def generate_all(self) -> list[FuzzCase]:
        """Generate all fuzz cases."""
        cases = []
        cases += self.fuzz_invalid_packet_type()
        cases += self.fuzz_remaining_length_overflow()
        cases += self.fuzz_empty_packet()
        cases += self.fuzz_connect_oversized_client_id()
        cases += self.fuzz_connect_invalid_protocol_version()
        cases += self.fuzz_connect_invalid_flags()
        cases += self.fuzz_publish_topic_injection()
        cases += self.fuzz_publish_oversized_payload()
        cases += self.fuzz_publish_invalid_qos()
        cases += self.fuzz_random_mutation(build_connect(), n=20)
        log.info(f"[*] Generated {len(cases)} fuzz cases across {len(set(c.category for c in cases))} categories")
        return cases

# ─── Fuzzer Engine ────────────────────────────────────────────────────────────

class MQTTFuzzer:
    def __init__(self, host: str, port: int, timeout: float = 3.0, delay: float = 0.1):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.delay = delay
        self.results: list[FuzzCase] = []

    def _send_and_receive(self, payload: bytes) -> Optional[bytes]:
        """Send raw bytes to broker, return response if any."""
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as s:
                s.sendall(payload)
                try:
                    return s.recv(4096)
                except socket.timeout:
                    return None
        except ConnectionRefusedError:
            return b"CONNECTION_REFUSED"
        except Exception as e:
            return f"ERROR:{e}".encode()

    def _detect_anomaly(self, case: FuzzCase, response: Optional[bytes]) -> tuple[bool, str]:
        """Determine if the response indicates anomalous broker behavior."""
        if response is None:
            return True, "No response / timeout (possible crash or hang)"
        if response == b"CONNECTION_REFUSED":
            return True, "Broker refused connection unexpectedly"
        if response.startswith(b"ERROR:"):
            return True, f"Socket error: {response.decode()}"
        # CONNACK with non-standard return codes
        if len(response) >= 4 and response[0] == MQTT_CONNACK:
            rc = response[3]
            if rc not in [0, 1, 2, 3, 4, 5]:
                return True, f"Unknown CONNACK return code: {rc}"
        return False, ""

    def run(self, cases: list[FuzzCase]) -> list[FuzzCase]:
        """Execute all fuzz cases against the target broker."""
        log.info(f"[*] Target: mqtt://{self.host}:{self.port}")
        log.info(f"[*] Running {len(cases)} fuzz cases...")

        for case in cases:
            response = self._send_and_receive(case.payload)
            case.response = response.hex() if response else None
            case.anomaly, case.anomaly_reason = self._detect_anomaly(case, response)

            status = "⚠️  ANOMALY" if case.anomaly else "✓"
            log.info(f"  [{status}] Case #{case.id:03d} | {case.category} | {case.description[:60]}")
            if case.anomaly:
                log.warning(f"          → {case.anomaly_reason}")

            self.results.append(case)
            time.sleep(self.delay)

        anomalies = [c for c in self.results if c.anomaly]
        log.info(f"\n[+] Done. {len(anomalies)}/{len(cases)} anomalies detected.")
        return self.results

    def save_report(self, output_dir: str = "reports"):
        """Save results to JSON report."""
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = f"{output_dir}/report_{timestamp}.json"

        report = {
            "meta": {
                "target": f"{self.host}:{self.port}",
                "timestamp": timestamp,
                "total_cases": len(self.results),
                "anomalies": len([c for c in self.results if c.anomaly]),
            },
            "results": [c.to_dict() for c in self.results]
        }

        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        log.info(f"[+] Report saved: {report_path}")
        return report_path

# ─── Entry Point ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="MQTTfuzz — IoT Protocol Fuzzer")
    parser.add_argument("--host", default="127.0.0.1", help="Broker host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=1883, help="Broker port (default: 1883)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout in seconds")
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between cases (seconds)")
    parser.add_argument("--output", default="../reports", help="Report output directory")
    args = parser.parse_args()

    generator = MQTTFuzzGenerator()
    cases = generator.generate_all()

    fuzzer = MQTTFuzzer(host=args.host, port=args.port, timeout=args.timeout, delay=args.delay)
    fuzzer.run(cases)
    fuzzer.save_report(output_dir=args.output)

if __name__ == "__main__":
    main()
