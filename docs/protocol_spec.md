# AegisLEO — Protocol Specification

## Overview

AegisLEO uses a two-phase protocol over a half-duplex LoRa RF link: a session establishment phase (key exchange) followed by a telemetry streaming phase. Telemetry flows satellite → ground; ACK/NACK responses flow ground → satellite over the same link. Both directions use the same transport framing layer.

---

## Transport Framing

All data — in both directions — is wrapped in a byte-stuffed transport frame.

```
┌────────────┬───────────────────────────┬─────────────┬──────────┐
│ FRAME_START│ STUFFED_LENGTH (4 bytes)  │ PAYLOAD     │ FRAME_END│
│ 0x7E       │ big-endian, byte-stuffed  │ (JSON, UTF8)│ 0x7F     │
└────────────┴───────────────────────────┴─────────────┴──────────┘
```

**Byte-stuffing:** The length field is byte-stuffed so `0x7E`, `0x7F`, and `0x7D` never appear raw inside it. Escape byte is `0x7D`; stuffed byte is `original XOR 0x20`.

**MTU:** LoRa DTU limit is ~240 bytes wire size. Each logical packet is serialized as canonical JSON, zlib-compressed and base64-encoded, then split into chunks: 160 characters per chunk for `session_init`, 110 for telemetry.

---

## Packet Types

### 1. Session Init (`session_init`)

Sent by the satellite at the start of each session to perform ML-KEM key exchange. It travels as `si` chunks (see below).

```json
{
  "type": "session_init",
  "spacecraft_id": "AegisLEO-SAT-1",
  "session_id": "<16-char hex>",
  "kem_ciphertext": "<base64 ML-KEM-1024 ciphertext>",
  "signature": "<base64 ML-DSA-65 signature>"
}
```

The signature covers the canonical JSON of the other four fields. The satellite's ML-DSA public key is pre-provisioned to the ground station, not sent in the packet. The ground station verifies the signature, decapsulates `kem_ciphertext` with its ML-KEM private key to recover the shared secret, then derives the AES-256-GCM session key via HKDF-SHA256.

### 2. Chunk envelope (`si` / `tc`)

Every logical packet is split into chunks. Each chunk is a JSON envelope:

```json
{
  "t": "si | tc",
  "sid": "<session_id>",
  "mid": <telemetry sequence; telemetry chunks only>,
  "i": <chunk_index>,
  "n": <total_chunks>,
  "d": "<fragment of base64(zlib(packet JSON))>",
  "c": <crc32 of this fragment>
}
```

The ground station reassembles all `n` chunks before processing. Missing chunks trigger a NACK.

### 3. Telemetry packet

**Outer packet** (after reassembly; signed, sent over the air):

```json
{
  "type": "telemetry",
  "spacecraft_id": "AegisLEO-SAT-1",
  "session_id": "<session_id>",
  "nonce": "<base64 12-byte AES-GCM nonce>",
  "ciphertext": "<base64 AES-256-GCM ciphertext+tag>",
  "signature": "<base64 ML-DSA-65 signature>"
}
```

The `signature` covers the canonical JSON of the outer packet core (every field except `signature`). Canonical JSON uses compact separators and sorted keys. The ground station verifies it before decrypting.

**Inner frame** (inside `ciphertext`; AES-GCM AAD = spacecraft ID):

```json
{
  "version": 1,
  "spacecraft_id": "AegisLEO-SAT-1",
  "apid": 100,
  "sequence": <int>,
  "timestamp": <Unix seconds, int>,
  "payload": {
    "temp_c": <float>,
    "battery_pct": <int>,
    "bus_v": <float>,
    "bus_i": <float>,
    "state": "<NOMINAL|TX_WINDOW|SAFE_MODE|SUNPOINT>",
    "latitude": <float>,
    "longitude": <float>,
    "altitude_km": <float>
  }
}
```

### 4. ACK

```json
{"t": "ack", "sid": "<session_id>", "mid": <int>}
```

### 5. NACK

```json
{"t": "nack", "sid": "<session_id>", "mid": <int>, "m": [<missing chunk indices>]}
```

The satellite retransmits only the missing chunks listed in the NACK.

---

## Session and Telemetry Sequence

![AegisLEO v1 session and telemetry sequence](images/aegisleo-sessionstate.png)

*Editable source: [aegisleo-sessionstate.svg](images/aegisleo-sessionstate.svg)*

---

## CCSDS Alignment

Packet structure is inspired by the CCSDS Space Packet Protocol (CCSDS 133.0-B-2): the `apid` (Application Process Identifier) and `sequence` counter follow CCSDS conventions. Frames are JSON, not CCSDS-compliant binary Space Packets. Frame building lives in `ccsds/frame.py`; `ccsds/packet.py` is a compatibility shim.

---

## Replay Protection

The ground station keeps a separate sliding replay window (64 sequence numbers) for each session. Packets with a sequence number outside the window or already seen are rejected with a NACK. (In the planned v2.0 composite ThreatScore, replay status would carry a proposed weight of 0.1.)

Window implementation: `groundstation/replay_window.py`
