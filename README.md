# Secure UAV Command and Control System

A distributed UAV Command-and-Control (C2) system implementing manual
ElGamal cryptography, mutual authentication, session management, and
secure group broadcasting.

------------------------------------------------------------------------

## Overview

This project implements a secure command-and-control system for UAV
(drone) fleets using:

-   **Manual ElGamal Implementation** - All cryptographic operations
    implemented from scratch
-   **Mutual Authentication** - Both MCC and drones prove their
    identities
-   **Session Key Management** - Unique keys for each session
-   **Group Broadcasting** - Secure fleet-wide commands
-   **Digital Signatures** - Message integrity and non-repudiation

### Key Design Principles

1.  No high-level asymmetric crypto libraries
2.  Strong security primitives (SHA-256, HMAC, AES-256-CBC, ElGamal)
3.  Scalable multi-threaded MCC
4.  Freshness via timestamps and nonces

------------------------------------------------------------------------

## Features

### Cryptographic Operations (Manual Implementation)

-   Modular exponentiation (square-and-multiply)
-   Extended Euclidean algorithm (modular inverse)
-   Miller--Rabin primality testing
-   Safe prime generation
-   ElGamal encryption/decryption
-   ElGamal digital signatures
-   Session key derivation (SHA-256 based)
-   Group key aggregation

### Protocol Features

-   Phase 0: Secure parameter initialization
-   Phase 1: Mutual authentication
-   Phase 2: Session key confirmation (HMAC)
-   Phase 3: Secure group key broadcast

### System Features

-   Multi-threaded MCC server
-   Thread-safe fleet registry
-   Interactive CLI (`list`, `broadcast`, `shutdown`)
-   Persistent parameter storage (`mcc_config.json`)

------------------------------------------------------------------------

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Mission Control Center (MCC)             │
│  ┌────────────┐  ┌─────────────┐  ┌──────────────────┐    │
│  │Main Thread │→ │Drone Thread │→ │ Fleet Registry   │    │
│  │  (Listen)  │  │  (Auth)     │  │ (Thread-Safe)    │    │
│  └────────────┘  └─────────────┘  └──────────────────┘    │
│         ↓                ↓                  ↓               │
│    Port 5000      ElGamal Auth      {Drone: SK, Socket}   │
└─────────────────────────────────────────────────────────────┘
                            ↕ TCP Sockets
┌─────────────────────────────────────────────────────────────┐
│                         Drones                               │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐                  │
│  │ DRONE-001│  │ DRONE-002│  │ DRONE-003│  ...              │
│  └──────────┘  └──────────┘  └──────────┘                  │
│       ↓              ↓              ↓                        │
│   Verify Params   Auth + SK    Receive Broadcasts          │
└─────────────────────────────────────────────────────────────┘
```

### Communication Flow

```
Phase 0: Parameter Initialization
MCC → Drone: ⟨p, g, SL, TS₀, ID_MCC, Signature⟩

Phase 1A: Drone Authentication
Drone → MCC: ⟨TS_i, RN_i, ID_Di, E(K_D,MCC), Signature_Di⟩

Phase 1B: MCC Authentication
MCC → Drone: ⟨TS_MCC, RN_MCC, ID_MCC, E(K_D,MCC), Signature_MCC⟩

Phase 2: Session Key Confirmation
Drone → MCC: HMAC_SK(ID_Di ∥ TS_final)
MCC → Drone: SUCCESS or MISMATCH

Phase 3: Group Key Distribution
MCC → All Drones: AES_SK(GK) + HMAC

Fleet Commands:
MCC → All Drones: AES_GK(Command) + HMAC
```

---

## File Structure

```
/
│
├── crypto_utils.py           # Core cryptographic primitives (manual impl)
│   ├── Modular arithmetic
│   ├── Prime generation
│   ├── ElGamal encryption/decryption
│   ├── ElGamal signatures
│   └── AES/HMAC wrappers
│
├── mcc.py                     # Mission Control Center server
│   ├── Multi-threaded TCP server
│   ├── Phase 0-3 implementation
│   ├── Fleet registry
│   └── CLI interface
│
├── drone.py                   # Drone client
│   ├── Parameter verification
│   ├── Authentication protocol
│   └── Command reception
│
├── attacks.py                 # Security demonstrations
│   ├── Replay attack
│   ├── MitM tampering
│   └── Unauthorized access
│
├── authorized_drones.txt      # Drone whitelist
├── mcc_config.json            # MCC parameters (auto-generated)
|__ benchmark.py               # benchmarking test suite
│
├── SECURITY.md                # Security analysis
└── README.md                  # This file
```

---
---

## Security Analysis

For detailed security analysis, see [SECURITY.md](SECURITY.md).

### Key Security Properties

 **Mutual Authentication** - Both parties prove identity  
 **Confidentiality** - ElGamal + AES-256 encryption  
 **Integrity** - Digital signatures + HMAC-SHA256  
 **Freshness** - Timestamps + nonces prevent replay  
 **Authorization** - Whitelist-based drone access  
 **Non-Repudiation** - Digital signatures are binding  
 **Forward Secrecy** - Session-level only (not perfect)

### Attack Resistance (attack.py)

| Attack Type | Defense Mechanism | Status |
|-------------|-------------------|--------|
| Replay | Timestamps + Nonces | Protected |
| MitM | Digital Signatures | Protected |
| Unauthorized Access | Authorization List | Protected |

---

## Performance Benchmarks

### 1. Prime Generation Performance

  | Bit Length   | Avg (s)   | Min (s)   | Max (s)   | Runs     |
  | ------------ | --------- | --------- | --------- | ------   |
  | 512 bits     | 18.40     | 1.04      | 46.26     | 6        |
  | 1024 bits    | 182.69    | 11.65     | 322.69    | 6        |

### 2. Modular Exponentiation

   | Bit length   | Time per op |
   | ------------ | ----------- |
   | 512-bit      | 1.22 ms     |
   | 1024-bit     | 6.89 ms     |

### 3. ElGamal Operations (512-bit)
 
 | Operation   | Avg time   | Ops/sec   |
 | ----------- | ---------- | -------   |
 | KeyGen      | 21368 ms   | ~0        |
 | Encrypt     | 2.55 ms    | 392       |
 | Decrypt     | 1.38 ms    | 724       |
 | Sign        | 1.44 ms    | 694       |
 | Verify      | 3.15 ms    | 318       |

### 4. Protocol Phase Timing (512-bit)

  | Phase      | Time
  | ---------- | ---------
  | Phase 0    | 1.54 ms
  | Phase 1A   | 4.02 ms
  | Phase 1B   | 3.85 ms
  | Phase 2    | 0.02 ms
  | GroupKey   | 6.19 ms

### 5. Packet Sizes

  | Message        | Size
  | ---------------| -----------
  | Phase 0        | 234 bytes
  | GroupKey pkt   | 101 bytes
  | Broadcast pkt  | 69 bytes
  | Shutdown pkt   | 41 bytes

------------------------------------------------------------------------

## Security Properties

  |Property           |Mechanism             |Status
  |-------------------|--------------------- |--------
  |Confidentiality    |ElGamal + AES         |✔
  |Integrity          |Signatures + HMAC     |✔
  |Freshness          |Timestamps + Nonces   |✔
  |Authentication     |Public keys           |✔
  |Replay resistance  |Nonces                |✔
  |Authorization      |Whitelist             |✔
  |DoS protection     |Not implemented       |⚠

------------------------------------------------------------------------

## Installation

``` bash
pip install pycryptodome
```

Run MCC:

``` bash
python mcc.py
```

Open separate terminals for each drone:

Run a drone:

``` bash
python drone.py DRONE-001
python drone.py DRONE-002
python drone.py DRONE-002
```

Run attacks:

``` bash
python attacks.py all
```

---


### MCC Commands

In the MCC terminal, use the CLI:

#### List Connected Drones
```bash
MCC> list
```

Output:
```
Active Drones: 2
  1. DRONE-001 (127.0.0.1:54321) - Connected
  2. DRONE-002 (127.0.0.1:54322) - Connected
  2. DRONE-003 (127.0.0.1:54323) - Connected
```

#### Broadcast Command
```bash
MCC> broadcast MISSION_START
```

#### Shutdown
```bash
MCC> shutdown
```

---
