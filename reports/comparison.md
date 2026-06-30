# Cross-Broker Comparison Report

**Mosquitto** vs **EMQX**

| Metric | Value |
|--------|-------|
| Total cases | 58 |
| Mosquitto anomalies | 24 |
| EMQX anomalies | 7 |
| Both anomaly | 2 |
| Mosquitto only | 22 |
| EMQX only | 5 |
| Agree (both OK) | 29 |

## Shared Anomalies

- **Case #8** — Empty/truncated packet:  (`malformed_header`)
  - Mosquitto: `No response / timeout (possible crash or hang)`
  - EMQX: `No response / timeout (possible crash or hang)`
- **Case #10** — Empty/truncated packet: 10 (`malformed_header`)
  - Mosquitto: `No response / timeout (possible crash or hang)`
  - EMQX: `No response / timeout (possible crash or hang)`

## Mosquitto-Only Anomalies

- **Case #1** — Invalid packet type: 0x00 (`malformed_header`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #2** — Invalid packet type: 0xF0 (`malformed_header`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #3** — Invalid packet type: 0xFF (`malformed_header`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #4** — Invalid packet type: 0x01 (`malformed_header`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #5** — Invalid packet type: 0x0F (`malformed_header`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #24** — Topic injection: b'#' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #25** — Topic injection: b'+' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #26** — Topic injection: b'../../../etc/passwd' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #27** — Topic injection: b'$SYS/broker/uptime' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #28** — Topic injection: b'\x00\x00' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #29** — Topic injection: b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #30** — Topic injection: b'topic\x00injected' (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #31** — Topic injection: b"' OR '1'='1" (`publish_topic`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #32** — Oversized payload (1024 bytes) (`publish_payload`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #33** — Oversized payload (65535 bytes) (`publish_payload`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #34** — Oversized payload (131072 bytes) (`publish_payload`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #35** — Invalid QoS value: 3 (`publish_qos`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #36** — Invalid QoS value: 4 (`publish_qos`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #37** — Invalid QoS value: 7 (`publish_qos`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #38** — Invalid QoS value: 255 (`publish_qos`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #42** — Mutated CONNECT at byte 0 (`random_mutation`)
  - Reason: `Socket error: ERROR:[Errno 104] Connection reset by peer`
- **Case #55** — Mutated CONNECT at byte 1 (`random_mutation`)
  - Reason: `No response / timeout (possible crash or hang)`

## EMQX-Only Anomalies

- **Case #9** — Empty/truncated packet: 00 (`malformed_header`)
  - Reason: `No response / timeout (possible crash or hang)`
- **Case #18** — Invalid protocol version: 0x05 (`connect_fuzzing`)
  - Reason: `Unknown CONNACK return code: 149`
- **Case #45** — Mutated CONNECT at byte 12 (`random_mutation`)
  - Reason: `No response / timeout (possible crash or hang)`
- **Case #54** — Mutated CONNECT at byte 10 (`random_mutation`)
  - Reason: `No response / timeout (possible crash or hang)`
- **Case #57** — Mutated CONNECT at byte 3 (`random_mutation`)
  - Reason: `No response / timeout (possible crash or hang)`

## Key Observations

- **Mosquitto is more strict** — it rejects more malformed input with connection resets.
- **Mosquitto enforces stricter topic validation** — all malformed topics trigger connection resets, while EMQX handles them gracefully.
- **EMQX shows anomalous CONNACK behavior** — returns non-standard return codes for certain protocol versions.
