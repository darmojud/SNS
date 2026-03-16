# SNS Assignment 3: Distributed Kerberos-like Authentication System

A distributed authentication system implementing a Kerberos-like protocol with Schnorr signatures and threshold verification. This system demonstrates Byzantine fault tolerance by requiring at least 2 valid signatures from independent authorities.

## Overview

This project implements a distributed authentication protocol with the following components:

- **Phase 1**: Manual cryptographic foundations (Schnorr signatures, AES-256-CBC)
- **Phase 2**: Distributed key management for 6 independent authorities
- **Phase 3**: Authority and server implementation (AS nodes, TGS nodes, Service Server)
- **Phase 4**: Client orchestration with multi-signature collection

## Architecture

```
Client
  ↓
  ├─→ AS_1 (port 5001) ─┐
  ├─→ AS_2 (port 5002) ─┼─→ Collect ≥2 signatures → TGT
  └─→ AS_3 (port 5003) ─┘
  
  ↓ (with TGT)
  
  ├─→ TGS_1 (port 6001) ─┐
  ├─→ TGS_2 (port 6002) ─┼─→ Collect ≥2 signatures → Service Ticket
  └─→ TGS_3 (port 6003) ─┘
  
  ↓ (with Service Ticket)
  
  └─→ Service Server (port 7001) → Verify ≥2 signatures → Grant Access
```

## Project Structure

```
assignment3/
├── crypto_utils.py          # Phase 1: Cryptographic primitives
├── master_keygen.py         # Phase 2: Key generation and distribution
├── as_node.py              # Phase 3: Authentication Server nodes
├── tgs_node.py             # Phase 3: Ticket Granting Server nodes
├── service_server.py       # Phase 3: Service verification server
├── client.py               # Phase 4: Client orchestration
├── test_system.py          # Automated system test
├── run_system.sh           # Script to start all servers
└── README.md               # This file
```

## Quick Start

### 1. Generate Keys

First, generate the cryptographic keys for all authorities:

```bash
python3 master_keygen.py
```

This creates:

- `as_1_private.json`, `as_2_private.json`, `as_3_private.json`
- `tgs_1_private.json`, `tgs_2_private.json`, `tgs_3_private.json`
- `public_keys.json` (shared public keys)

### 2. Run Automated Test

The easiest way to test the system:

```bash
python3 test_system.py
```

This will:

1. Start all 6 authority nodes (3 AS + 3 TGS)
2. Start the service server
3. Run a client test
4. Verify the complete protocol flow
5. Clean up all processes

### 3. Manual Testing

#### Terminal 1-3: Start AS Nodes

```bash
python3 as_node.py AS_1 5001
python3 as_node.py AS_2 5002
python3 as_node.py AS_3 5003
```

#### Terminal 4-6: Start TGS Nodes

```bash
python3 tgs_node.py TGS_1 6001
python3 tgs_node.py TGS_2 6002
python3 tgs_node.py TGS_3 6003
```

#### Terminal 7: Start Service Server

```bash
python3 service_server.py FILE_SERVICE 7001
```

#### Terminal 8: Run Client

```bash
python3 client.py alice FILE_SERVICE localhost 7001
```

### 4. Using the Startup Script

Alternatively, use the provided script to start all servers:

```bash
./run_system.sh
```

Then in another terminal:

```bash
python3 client.py alice FILE_SERVICE localhost 7001
```

Press Ctrl+C in the first terminal to stop all servers.

## Security Features

### Schnorr Signatures

- Each authority independently signs tickets using Schnorr signatures
- Signatures include authority ID to prevent replay attacks
- Nonces are generated using OS-level secure random number generator

### Threshold Verification

- Service server requires **at least 2 valid signatures** from different authorities
- Prevents single point of failure
- Tolerates compromise of up to 1 authority (Byzantine fault tolerance)

### Cryptographic Primitives

- **Modular Exponentiation**: Manual implementation (no crypto libraries)
- **Schnorr Signatures**: Challenge-response protocol with SHA-256
- **AES-256-CBC**: Symmetric encryption with PKCS#7 padding
- **Domain Parameters**: RFC 5114 1024-bit MODP group

## Protocol Flow

### Phase 1: TGT Request (Client → AS Cluster)

1. Client creates TGT payload with metadata
2. Client contacts all 3 AS nodes
3. Each AS node independently signs the payload
4. Client collects ≥2 signatures
5. Client constructs TGT with collected signatures

### Phase 2: Service Ticket Request (Client → TGS Cluster)

1. Client creates Service Ticket payload
2. Client contacts all 3 TGS nodes (presenting TGT)
3. Each TGS node independently signs the payload
4. Client collects ≥2 signatures
5. Client constructs Service Ticket with collected signatures

### Phase 3: Service Access (Client → Service Server)

1. Client presents Service Ticket to service
2. Service server verifies:
   - Service ID matches
   - At least 2 valid signatures from different authorities
   - Signatures are cryptographically valid
3. If verified, service grants access

## Testing

### Successful Access Test

```bash
python3 test_system.py
```

Expected output:

```
✓ TEST PASSED: Protocol completed successfully!
```

### Manual Client Test

```bash
# After starting all servers
python3 client.py alice FILE_SERVICE localhost 7001
```

Expected output:

```
PROTOCOL COMPLETED SUCCESSFULLY
✓ ACCESS GRANTED!
```

## Implementation Details

### Ticket Structure

```json
{
  "client_id": "alice",
  "service_id": "FILE_SERVICE",
  "timestamp": 1773625132,
  "lifetime": 3600,
  "session_key": "hex_encoded_key",
  "signatures": [
    {
      "authority_id": "AS_1",
      "R": 12345...,
      "s": 67890...
    },
    ...
  ]
}
```

### Signature Verification

The service server:

1. Reconstructs the ticket payload (without signatures)
2. For each signature, verifies: `g^s ≡ R · y^e (mod p)`
3. Ensures signatures are from different authorities
4. Requires at least 2 valid signatures

## Configuration

### Port Assignments

- AS Nodes: 5001-5003
- TGS Nodes: 6001-6003
- Service Server: 7001 (configurable)

### Customization

To use different ports or add more authorities, modify:

- `client.py`: Update `as_nodes` and `tgs_nodes` lists
- Start servers with custom ports as command-line arguments

## Dependencies

```bash
pip install cryptography
```

The system uses:

- `cryptography` library (only for AES-256-CBC symmetric encryption)
- Standard Python libraries: `socket`, `json`, `hashlib`, `os`

**Note**: Asymmetric cryptography (Schnorr signatures) is implemented manually without libraries.

## Key Features

* **Distributed Trust**: No single authority can forge valid tickets
* **Byzantine Fault Tolerance**: System works even if 1 authority is compromised
* **Independent Signing**: Each authority signs independently without coordination
* **Threshold Verification**: Service requires ≥2 valid signatures
* **Manual Cryptography**: Schnorr signatures implemented from scratch
* **Secure Random**: OS-level entropy for nonce generation

## Troubleshooting

### "Connection refused" errors

- Ensure all servers are started before running the client
- Check that ports are not already in use
- Wait 1-2 seconds after starting servers before running client

### "Only collected X signature(s)" errors

- Verify all authority nodes are running
- Check that private key files exist (run `master_keygen.py`)
- Ensure no firewall is blocking localhost connections

### "Ticket verification failed" errors

- Verify `public_keys.json` exists and is up to date
- Ensure ticket payload matches exactly between signing and verification
- Check that at least 2 authorities signed the ticket
