# AegisLEO

**Hardware-in-the-loop post-quantum satellite telemetry security testbed**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/platform-Raspberry%20Pi%205%20%7C%20Jetson%20Orin-green)
![Crypto](https://img.shields.io/badge/crypto-ML--KEM--1024%20%7C%20ML--DSA--65%20%7C%20AES--256--GCM-orange)

> Presented at **CypherCon 9** — Milwaukee, WI — April 2026  
> (Results and screenshots from a home demonstration; live RF demo was not run at the conference.)  
> [Talk slides (PDF)](docs/AegisLEO_CypherCon9_2026.pdf)

---

## What it is

AegisLEO is a research testbed for evaluating post-quantum cryptographic protections applied to satellite telemetry in a realistic adversarial environment. It implements a full ground-to-satellite link using physical LoRa radio hardware, with a dedicated adversary node that injects anomalous telemetry to exercise the detection pipeline. Replay, MITM and fuzzing tools are v2.0 stubs. The working system was demonstrated at home; screenshots and recorded metrics were presented at CypherCon 9.

> **Update — December 2026:** v1 (this branch) is the working build used for the CypherCon 9 results. v2.0 items in the roadmap are planned, not yet implemented. Following NSA/CISA/ONCD's Dec 2, 2026 guidance on AI-driven research into the lattice problems behind ML-KEM and ML-DSA, crypto-agility is a priority for future work. Full write-up: [Building AegisLEO on Medium](https://medium.com/@jamiegrunewald/building-aegisleo-post-quantum-cryptography-for-satellite-telemetry-in-a-home-lab-52068a8edf2e)

The system is designed around two core questions:

1. Can post-quantum cryptography (ML-KEM + ML-DSA per FIPS 203/204) be made practical on resource-constrained embedded hardware?
2. Can an ML-based anomaly detector meaningfully extend cryptographic verification to catch behavioral attacks that pass signature checks?

---

## Hardware

| Role | Hardware |
|---|---|
| Satellite node | Raspberry Pi 5 |
| Ground station | NVIDIA Jetson Orin Nano Super |
| RF link | Waveshare USB-TO-LoRa-HF, SX1262 (USB serial, both nodes) |
| Adversary node | Kali Linux VM (`darpa-01`) on Proxmox |

The adversary node operates on the same network segment and injects anomalous telemetry (spike, drift and flatline profiles via kali-inj-bridge.py) to exercise the detection pipeline under a post-breach threat model.

---

## Cryptographic Stack

| Primitive | Algorithm | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-1024 | FIPS 203 |
| Digital signatures | ML-DSA-65 | FIPS 204 |
| Symmetric encryption | AES-256-GCM | NIST |
| Key derivation | HKDF-SHA256 | RFC 5869 |

All post-quantum primitives are provided by [liboqs](https://github.com/open-quantum-safe/liboqs) via the Python bindings in [liboqs-python](https://github.com/open-quantum-safe/liboqs-python). See [docs/pqc_design.md](docs/pqc_design.md) for the full cryptographic design rationale.

---

## Anomaly Detection

A PyTorch sequence autoencoder is trained on nominal telemetry to establish a baseline reconstruction error profile. At runtime, each decrypted telemetry frame is scored against the model. Frames that pass signature verification but exhibit reconstruction error above threshold are flagged as behavioral anomalies.

In v1 each layer gives its own verdict: frames with an invalid signature or a replayed sequence number are rejected (NACK), and the autoencoder logs anomalous telemetry. A composite **ThreatScore** combining these is planned for v2.0, with these proposed weights:

| Signal | Proposed weight |
|---|---|
| Cryptographic verdict | 0.6 |
| ML anomaly score | 0.3 |
| Replay window status | 0.1 |

---

## Repository Structure

```
AegisLEO/
├── adversary/                      # Attack tools for detection pipeline testing
│   ├── kali-inj-bridge.py              # Demo injection: spike / drift / flatline profiles
│   ├── mitm_proxy.py                   # MITM proxy (v2.0 stub)
│   ├── packet_fuzzer.py                # Transport-layer frame fuzzer (v2.0 stub)
│   ├── replay_attack.py                # Packet replay (v2.0 stub)
│   └── telemetry_sniffer.py            # Passive frame capture (v2.0 stub)
├── ccsds/                          # CCSDS Space Packet Protocol framing
│   ├── ccsds_telemetry.py              # CCSDS telemetry type definitions (v2.0 stub)
│   ├── frame.py                        # Active: frame build/parse, canonical JSON
│   ├── packet.py                       # Compatibility shim → re-exports frame.py
│   └── telemetry_builder.py            # Typed frame builder (v2.0 stub)
├── common/                         # Shared utilities
│   ├── chunking.py                     # Chunk envelope helpers (v2.0 planned)
│   ├── demo_log.py                     # Structured demo output helpers
│   ├── protocol.py                     # Binary packet protocol (early prototype)
│   └── telemetry_model.py              # Telemetry dataclass (ML features, validation, mutation)
├── config/                         # Runtime configuration YAMLs (v2.0 — not yet loaded at runtime)
├── crypto/                         # Post-quantum cryptographic primitives
│   ├── aes_gcm.py                      # AES-256-GCM
│   ├── key_manager.py                  # Session key establishment + HKDF
│   ├── mldsa_signatures.py             # ML-DSA-65 (FIPS 204)
│   └── pq_kem.py                       # ML-KEM-1024 (FIPS 203)
├── docs/                           # Architecture, PQC design, protocol spec
├── experiments/                    # PQC benchmarks, LoRa throughput, packet sizing
├── groundstation/                  # Receiver + detection pipeline — runs on Jetson Orin
│   ├── feature_logger.py               # ML training data collection (CSV)
│   ├── receiver.py                     # Active: full secure receive loop
│   ├── reassembly.py                   # Chunk reassembly (ReassemblyFactory)
│   └── replay_window.py                # Sliding replay protection window
├── models/                         # Anomaly detection
│   ├── generate_normal_dataset.py      # Synthetic training data generator
│   ├── runtime_detector.py             # Live inference interface
│   ├── train_seq_autoencoder.py        # Autoencoder training script
│   └── window_dataset.py               # Sliding window dataset builder
├── radio/                          # LoRa radio abstraction (v2.0 stub)
├── satellite/                      # Transmitter — runs on Raspberry Pi 5
│   ├── transmitter.py                  # Active: LoRa + PQC + chunked framing (v0.13.0)
│   └── transmitter_legacy.py           # Historical: early LoRa version (reference only)
├── tests/                          # Pytest suite
└── tools/                          # Key generation, session bootstrap, inspection utilities
```

---

## Getting Started

### Prerequisites

- Python 3.10+
- [liboqs](https://github.com/open-quantum-safe/liboqs) compiled and installed
- [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) bindings installed
- Physical hardware (Pi 5 + Jetson Orin + SX1262 LoRa) for end-to-end runs; the pytest suite runs without hardware

### Install

```bash
git clone https://github.com/JamieGrunewald/AegisLEO.git
cd AegisLEO
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> **Note on liboqs-python:** The `oqs` package is not available on PyPI. Follow the [liboqs-python installation guide](https://github.com/open-quantum-safe/liboqs-python?tab=readme-ov-file#installation) to build and install it before proceeding.

### Generate keys

**Step 1 — ML-DSA-65 signing keypair (satellite node):**
```bash
python tools/generate_keys.py
```
Produces `keys/satellite_mldsa_secret.key` (Pi only) and `keys/satellite_mldsa_public.key` (copy to Jetson).

**Step 2 — ML-KEM-1024 KEM keypair (ground station):**
```bash
python tools/bootstrap_receiver_session.py
```
Produces `dev_secrets/groundstation/receiver_kem_private.key` (Jetson only) and `dev_secrets/satellite/receiver_kem_public.key` (copy to Pi).

### Run

**Satellite node (Pi 5):**
```bash  
python -m satellite.transmitter
```

**Ground station (Jetson Orin):**
```bash
python -m groundstation.receiver
```

**Adversary node (Kali VM — demo injection):**
```bash
python adversary/kali-inj-bridge.py --profile spike
python adversary/kali-inj-bridge.py --profile drift
python adversary/kali-inj-bridge.py --profile flatline
```

### Train the anomaly detector

```bash
# Generate nominal telemetry dataset
python -m models.generate_normal_dataset

# Train the sequence autoencoder
python -m models.train_seq_autoencoder
```

Trained model saved to models/seq_autoencoder.pt. In v1 the anomaly threshold is set in code; YAML-based configuration is planned for v2.0.

### Run tests

```bash
pytest tests/ -v
```

---

## Roadmap (v2.0)

**In progress (stubs in repo):**
- [ ] `radio/lora_serial.py` — LoRa serial abstraction layer for HackRF/RTL-SDR migration
- [ ] `radio/radio_config.py` — YAML config loader (replaces hardcoded constants in transmitter/receiver)
- [ ] `models/telemetry_anomaly_model.py` — unified model interface replacing rule-based detector
- [ ] `models/training_pipeline.py` — end-to-end training orchestration script
- [ ] `common/chunking.py` — shared chunk envelope utility (replaces inline logic in transmitter)
- [ ] `crypto/session_state.py` — consolidate SessionState (currently defined inline in key_manager.py)
- [ ] `ccsds/ccsds_telemetry.py` — formal CCSDS telemetry type definitions
- [ ] `config/` — wire YAML config loader so runtime values come from config files

**Planned:**
- [ ] Replace SX1262 LoRa with HackRF One (TX) + RTL-SDR v4 (RX) for over-the-air RF testing
- [ ] GNU Radio integration for Doppler shift and AWGN channel modeling
- [ ] InfluxDB + Grafana observability stack for real-time ThreatScore dashboards
- [ ] Hailo-10H accelerator for on-board LLM-assisted anomaly explanation

---

## Documentation

| Doc | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | System diagram, node roles, data flow, transport framing |
| [docs/pqc_design.md](docs/pqc_design.md) | Algorithm selection, key lifecycle, threat model |
| [docs/protocol_spec.md](docs/protocol_spec.md) | Packet types, session state machine, CCSDS alignment |
| [docs/RESULTS.md](docs/RESULTS.md) | Measured sizes, latencies, anomaly scores, and observations |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to run, report issues, and contribute |
| [docs/AegisLEO_CypherCon9_2026.pdf](docs/AegisLEO_CypherCon9_2026.pdf) | CypherCon 9 talk slides as presented (April 2026, Milwaukee) |
| [docs/AegisLEO_CypherCon9_2026_rev-Dec2026.pdf](docs/AegisLEO_CypherCon9_2026_rev-Dec2026.pdf) | Revised slides (Dec 2026): corrected figures, updated PQC context, model provenance |

---

## Author

**Jamie Grunewald**
M.S. Cybersecurity — University of Delaware (NSA CAE-accredited)
U.S. Military Veteran

[GitHub](https://github.com/JamieGrunewald) · [LinkedIn](https://linkedin.com/in/jamiegrunewald)

---

## License

MIT — see [LICENSE](LICENSE)
