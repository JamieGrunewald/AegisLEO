# AegisLEO — Measured Results & Observations

This document records concrete measurements and qualitative observations from the working testbed. Numbers are from the configuration used for the CypherCon 9 demonstration and subsequent lab runs.

## Cryptographic Overhead

| Item                              | Approximate Size / Cost          |
|-----------------------------------|----------------------------------|
| ML-KEM-1024 ciphertext            | 1 568 bytes                      |
| ML-DSA-65 signature               | 3 309 bytes                      |
| Full session_init packet          | ≈ 6 716 bytes                    |
| Chunks required                   | 42 (160-byte payload per chunk, within the 240-byte LoRa frame limit) |
| ML-KEM computation                | 5–15 ms                          |
| Session init over the air         | ≈ 5 minutes (42 chunks, 7 NACK cycles in the captured run) |
| Per-packet ML-DSA-65 sign         | 10–30 ms (Pi 5, load-dependent)  |

After session establishment, per-packet cost is dominated by AES-256-GCM and is negligible at the testbed’s telemetry rate.

## Anomaly Detection

- Model: sequence autoencoder (11 → 32 → 16 → 32 → 11)
- Training: 2 000 synthetic nominal telemetry samples, calibrated to ranges observed on the hardware (≈21–22 °C, 88–99 % battery, 5.0–5.09 V bus)
- Threshold: mean + 3σ ≈ **5.27** (auto-tuned) for the model used in the captured results; see *Model provenance* below
- Nominal scores observed in operation: typically 0.9–3.0
- Adversarial injections (temperature 85 °C, battery 12 %, bus voltage 2.1 V, etc.): scores often > 100 and in some runs > 800

The cryptographic layer rejected all forged signatures before the ML layer was invoked. When the crypto layer was bypassed for testing, the autoencoder still flagged the anomalous sensor values.

### Model provenance

The captured results (anomaly scores, screenshots, and CypherCon 9 slides 20–24) were scored by an autoencoder trained with the committed settings in `models/train_seq_autoencoder.py`: 20 epochs, learning rate 1e-3, threshold **5.27**. That model file was later overwritten.

On 2026-04-01 the ground-station model was retrained with 100 epochs at learning rate 1e-4 (preserved on branch `jetson-demo-snapshot`), producing a threshold of **8.83**. That run is the training output shown on CypherCon slide 19, and it is the model currently on the ground station.

The conclusions do not depend on which model is used: nominal telemetry (0.94–2.97) falls below both thresholds, and injected telemetry (216–863) falls far above both.

## Link Behavior

- Radios: Waveshare USB-TO-LoRa-HF (SX1262), LoRa SF7, 125 kHz bandwidth
- The CypherCon 9 runs used the modules at 868 MHz. Since 868 MHz is the European band, the modules are now configured for the US 915 MHz band (channel 65, 17 dBm), confirmed by reading both modules' settings in December 2026

- Operated successfully under approximately 20 % packet loss
- Session initialization completed across multiple NACK rounds
- 12 of 16 telemetry packets delivered over 94 minutes of operation in the captured run
- Chunk + NACK reassembly recovered missing segments without full retransmission of the large session_init packet

## Qualitative Lessons

- Near-field RF saturation can produce complete receive failure even when the software is correct; geometry matters.
- Inconsistent timeout constants across modules can silently drop sessions; shared configuration is essential.
- Post-quantum ciphertext and signature sizes are manageable with proper chunking, but they change the character of the link compared with classical ECDH/ECDSA.
- Independent behavioral detection adds meaningful defense-in-depth against the post-breach case in which an adversary can produce valid signatures or has compromised the signing key.
