# SECURITY.md

This document explains how the UAV Command-and-Control protocol ensures **Freshness** and **Forward Secrecy**.

---

## 1. Freshness Guarantees

The protocol prevents **replay attacks** through multiple layers of defense: timestamps, nonces, and session key derivation.

### Mechanism 1: Timestamps

Every message includes a timestamp that is verified and included in digital signatures.

**Phase 0 - Parameter Initialization:**
```python
timestamp = int(time.time() * 1000).to_bytes(8, byteorder='big')
message_content = p_bytes + g_bytes + sl_bytes + timestamp + mcc_id_bytes
signature = elgamal_sign(hash(message_content), private_key, p, g)
```
- MCC sends: `⟨p ∥ g ∥ SL ∥ TS0 ∥ ID_MCC ∥ Signature⟩`
- Timestamp is signed, preventing modification
- Drones can reject outdated parameters

**Phase 1A - Drone Authentication:**
```python
ts_i = int(time.time()).to_bytes(8, byteorder='big')
data_to_sign = ts_i + rn_i + drone_id.encode() + ciphertext_bytes
```
- MCC verifies: `|current_time - ts_i| ≤ replay_window_seconds` (default: 300s)
- Implementation enforces explicit time bounds:
```python
ts_i_value = int.from_bytes(ts_i, 'big')
now_s = int(time.time())
if abs(now_s - ts_i_value) > self.replay_window_seconds:
    raise ValueError("Replay detected: stale timestamp")
```

**Phase 1B - MCC Response:**
```python
ts_mcc = int(time.time()).to_bytes(8, byteorder='big')
```
- Proves MCC is responding to current request, not replaying old response

### Mechanism 2: Nonces (Random Numbers)

Each session uses unique 256-bit cryptographically secure random nonces.

**Phase 1A - Drone Nonce:**
```python
RN_i = secrets.token_bytes(32)  # 256-bit random
```
- Probability of collision: 2^-256 (negligible)
- MCC tracks used nonces to detect replays:
```python
def is_nonce_reused(self, drone_id, nonce_bytes):
    key = (drone_id, nonce_hex)
    if key in self.seen_nonces:
        raise ValueError("Replay detected: nonce reuse")
    self.seen_nonces[key] = timestamp
```

**Phase 1B - MCC Nonce:**
```python
rn_mcc = secrets.token_bytes(32)
```
- Links Phase 1A and 1B together
- Each session gets independent random values

### Mechanism 3: Session Key Derivation

The session key cryptographically binds all fresh elements:

```python
SK = SHA256(K_D,MCC ∥ TS_i ∥ TS_MCC ∥ RN_i ∥ RN_MCC)
```

**Why Replay Attacks Fail:**

| Component | Session 1 | Session 2 (Replay) | Result |
|-----------|-----------|-------------------|--------|
| K_D,MCC | K₁ (random) | K₁ (same - replayed) | Different inputs below |
| TS_i | TS₁ | TS₁ (old - rejected) | Timestamp check fails |
| TS_MCC | TS_MCC₁ | TS_MCC₂ (new) | MCC generates fresh TS |
| RN_i | RN₁ | RN₁ (reused - rejected) | Nonce check fails |
| RN_MCC | RN_MCC₁ | RN_MCC₂ (new) | MCC generates fresh RN |
| **SK** | **SK₁** | **SK₂** | **SK₁ ≠ SK₂** |

Even if timestamp and nonce checks somehow pass, the HMAC verification will fail:
```python
# Drone computed in past: HMAC₁ = HMAC(data, SK₁)
# MCC expects now:        HMAC₂ = HMAC(data, SK₂)
# Since SK₁ ≠ SK₂:        HMAC₁ ≠ HMAC₂ → Authentication FAILS
```

**Result:** Triple-layered defense ensures replay attacks cannot succeed. 

---

## 2. Forward Secrecy Analysis

### What Forward Secrecy Means

- **Session-Level FS:** Compromise of session N doesn't reveal session N±1
- **Perfect FS (PFS):** Compromise of long-term keys doesn't reveal past sessions

### Session-Level Forward Secrecy  ACHIEVED

Each session generates fresh random material:

```python
# Phase 1A - Drone generates new secret
kd_mcc_bytes = secrets.token_bytes(32)  # Fresh 256-bit random
RN_i = secrets.token_bytes(32)          # Fresh nonce

# Phase 1B - MCC generates new nonce  
RN_MCC = secrets.token_bytes(32)        # Fresh nonce

# Derive unique session key
SK = SHA256(K_D,MCC ∥ TS_i ∥ TS_MCC ∥ RN_i ∥ RN_MCC)
```

**Mathematical Independence:**
```
Session 1: SK₁ = H(K₁ ∥ TS₁ᵢ ∥ TS₁ₘ ∥ RN₁ᵢ ∥ RN₁ₘ)
Session 2: SK₂ = H(K₂ ∥ TS₂ᵢ ∥ TS₂ₘ ∥ RN₂ᵢ ∥ RN₂ₘ)

Since K₁, RN₁ᵢ, RN₁ₘ are independent random from K₂, RN₂ᵢ, RN₂ₘ:
→ SK₁ and SK₂ are cryptographically independent
→ Compromise of SK₁ reveals nothing about SK₂
```

**Group Key Protection:**
```python
GK = SHA256(SK_D1 ∥ SK_D2 ∥ ... ∥ SK_Dn ∥ KR_MCC)
```
- Each GK depends on all current session keys
- Compromise of old GK doesn't help derive new GK (each SK changes)

### Perfect Forward Secrecy - LIMITED

**The Vulnerability:**

The protocol uses static ElGamal keys for encrypting the shared secret:

```python
# Phase 1A - Drone encrypts with MCC's long-term public key
C_i = ElGamal_Encrypt(K_D,MCC, MCC_public_key, p, g)

# Phase 1B - MCC encrypts with Drone's long-term public key  
C_MCC = ElGamal_Encrypt(K_D,MCC, Drone_public_key, p, g)
```

**Attack Scenario:**
```
Time T1: Drone authenticates
    - Sends: C_i = ElGamal(K, MCC_PK)
    - Attacker records C_i
    
Time T2: (months later) Attacker compromises MCC
    - Steals MCC's private key
    
Attack Steps:
1. Decrypt: K = ElGamal_Decrypt(C_i, MCC_private_key, p)
2. Reconstruct: SK = H(K ∥ TS_i ∥ TS_MCC ∥ RN_i ∥ RN_MCC)
   (TS_i, TS_MCC, RN_i, RN_MCC were all sent in plaintext)
3. Decrypt all past traffic: AES_Decrypt(ciphertext, SK)

Result: Past session compromised 
```

**Why This Happens:**
- ElGamal encryption/decryption uses long-term keys
- If private key is later stolen, all past ElGamal ciphertexts can be decrypted
- This reveals K_D,MCC, which reveals SK, which reveals all session data

### How to Achieve PFS (Recommended Enhancement)

Use **Ephemeral Diffie-Hellman** instead of static ElGamal encryption:

```python
# Phase 1A - Drone generates ephemeral keypair
a = secrets.randbelow(p - 2) + 1  # Ephemeral private (temporary)
A = pow(g, a, p)                   # Ephemeral public
# Send A (signed for authentication)

# Phase 1B - MCC generates ephemeral keypair
b = secrets.randbelow(p - 2) + 1  # Ephemeral private (temporary)
B = pow(g, b, p)                   # Ephemeral public
# Send B (signed for authentication)

# Both derive shared secret
shared_secret = pow(B, a, p)  # Drone: B^a mod p
shared_secret = pow(A, b, p)  # MCC:   A^b mod p
# Same value!

# Derive session key
SK = SHA256(shared_secret ∥ TS_i ∥ TS_MCC ∥ RN_i ∥ RN_MCC)

# CRITICAL: Delete ephemeral keys immediately
del a, b  # Gone forever
```

**PFS Achieved:**
- Ephemeral keys (a, b) exist only during handshake
- Even if long-term keys are later stolen, ephemeral keys are already deleted
- Attacker cannot reconstruct shared_secret = g^(ab) mod p
- Past sessions remain secure 

---

# Security Attack Demonstrations

## 1. Replay Attack

**Attack:**  
An attacker captures a valid Phase 1A authentication message from a legitimate drone and replays the same message at a later time.

**Defense:**  
- Timestamp freshness validation (300-second window)  
- Nonce reuse detection per drone  
- Session key mismatch leading to HMAC verification failure  

**Result:**  
Replay attempt is detected and rejected by the MCC.

---

## 2. Man-in-the-Middle (MitM) Tampering

**Attack:**  
An attacker intercepts Phase 0 parameter initialization and modifies cryptographic parameters (e.g., downgrading the prime `p`) before forwarding them to the drone.

**Defense:**  
- MCC digitally signs all Phase 0 parameters  
- Drone verifies the signature using MCC’s public key  

**Result:**  
Tampered parameters fail signature verification and are rejected.

---

## 3. Unauthorized Access

**Attack:**  
A rogue drone with an unregistered ID attempts to authenticate with the MCC.

**Defense:**  
- Drone ID is checked against `authorized_drones.txt`  
- Public key verification for registered drones only  

**Result:**  
Unauthorized drone is denied access and the connection is terminated.

---

## Summary Table

| Property | Status | Implementation |
|----------|--------|----------------|
| **Timestamp Freshness** |  Yes | 300s window enforced in code |
| **Nonce Uniqueness** |  Yes | Tracked per drone, reuse detected |
| **Session Independence** |  Yes | Fresh random values each session |
| **Replay Protection** |  Yes | Triple-layered (TS + Nonce + SK) |
| **Session-Level FS** |  Yes | Independent session keys |
| **Perfect FS** |  No | Static ElGamal keys used |

---

## Conclusion

The protocol provides **strong freshness guarantees** through:
1. Timestamp validation with configurable time window (default 300s)
2. Nonce tracking to detect reuse
3. Session key derivation binding all fresh elements
4. HMAC verification detecting any mismatch
