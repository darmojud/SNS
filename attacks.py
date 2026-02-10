"""
Security Attack Demonstrations for UAV Command and Control System

This script demonstrates three types of attacks and how the protocol defends against them:
1. Replay Attack - Re-sending Phase 1A messages
2. MitM Tampering - Modifying parameters in Phase 0
3. Unauthorized Access - Unknown drone attempting to connect

Usage:
    python attacks.py <attack_type>

    attack_type: replay | mitm | unauthorized
"""

import socket
import struct
import time
import sys
from crypto_utils import *


# ==============================================================================
# ATTACK 1: REPLAY ATTACK
# ==============================================================================


def replay_attack():
    """
    Demonstrate replay attack by capturing and re-sending Phase 1A message.

    Expected Outcome: MCC should detect and reject replayed messages due to
    timestamp validation or session state tracking.
    """
    print("\n" + "=" * 70)
    print(" ATTACK 1: REPLAY ATTACK")
    print("=" * 70)
    print("\n[ATTACKER] Objective: Capture Phase 1A and replay it")
    print("[ATTACKER] Expected Defense: Timestamp/Nonce validation\n")

    try:
        # Connect to MCC
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", 5000))
        print("[ATTACKER] ✓ Connected to MCC")

        # Receive Phase 0 parameters
        print("[ATTACKER] Receiving Phase 0 parameters...")
        msg_len_data = sock.recv(4)
        msg_len = struct.unpack("!I", msg_len_data)[0]
        phase0_msg = sock.recv(msg_len)

        # Parse parameters (simplified)
        from drone import parse_param_init_message

        params = parse_param_init_message(phase0_msg)
        print(f"[ATTACKER] ✓ Received parameters (SL={params['security_level']} bits)")

        # Load legitimate drone credentials
        print("[ATTACKER] Loading stolen DRONE-001 credentials...")
        drone_id = "DRONE-001"

        # Read from authorized_drones.txt
        with open("authorized_drones.txt", "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(":")
                if len(parts) == 2 and parts[0] == drone_id:
                    drone_private_key = int(parts[1])
                    drone_public_key = modular_exponentiation(
                        params["g"], drone_private_key, params["p"]
                    )
                    print(f"[ATTACKER] ✓ Found credentials for {drone_id}")
                    break
            else:
                print(f"[ATTACKER ERROR] {drone_id} not found in authorized_drones.txt")
                return

        # Create legitimate Phase 1A message
        print("[ATTACKER] Creating legitimate Phase 1A message...")
        kd_mcc_bytes = secrets.token_bytes(32)
        rn_i = secrets.token_bytes(32)
        ts_i = int(time.time()).to_bytes(8, byteorder="big")

        # Encrypt
        m_int = bytes_to_int(kd_mcc_bytes)
        c1, c2 = elgamal_encrypt(m_int, params["p"], params["p"], params["g"])

        # Sign
        ci_bytes = int_to_bytes(c1) + int_to_bytes(c2)
        data_to_sign = ts_i + rn_i + drone_id.encode() + ci_bytes
        msg_hash = sha256_hash_int(data_to_sign)
        r, s = elgamal_sign(msg_hash, drone_private_key, params["p"], params["g"])

        # Build message
        opcode = bytes([20])
        id_bytes = drone_id.encode()
        message = opcode + ts_i + rn_i
        message += struct.pack("!I", len(id_bytes)) + id_bytes
        message += struct.pack("!I", len(int_to_bytes(c1))) + int_to_bytes(c1)
        message += struct.pack("!I", len(int_to_bytes(c2))) + int_to_bytes(c2)
        message += struct.pack("!I", len(int_to_bytes(r))) + int_to_bytes(r)
        message += struct.pack("!I", len(int_to_bytes(s))) + int_to_bytes(s)

        # Send Phase 1A (first time - legitimate)
        print("[ATTACKER] Sending Phase 1A (Attempt 1 - Legitimate)...")
        sock.sendall(struct.pack("!I", len(message)))
        sock.sendall(message)

        # Receive Phase 1B
        resp_len_data = sock.recv(4)
        resp_len = struct.unpack("!I", resp_len_data)[0]
        phase1b = sock.recv(resp_len)
        print("[ATTACKER] ✓ Received Phase 1B response")

        # Close connection
        sock.close()
        print("[ATTACKER] Closed first connection\n")

        # REPLAY ATTACK: Send the same message again
        print("[ATTACKER] 💀 LAUNCHING REPLAY ATTACK...")
        print("[ATTACKER] Re-connecting and replaying captured Phase 1A...")
        time.sleep(1)

        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.connect(("127.0.0.1", 5000))

        # Receive Phase 0 again
        msg_len_data = sock2.recv(4)
        msg_len = struct.unpack("!I", msg_len_data)[0]
        sock2.recv(msg_len)

        # Replay the EXACT same Phase 1A message
        print(
            "[ATTACKER] Sending REPLAYED Phase 1A (same timestamp, nonce, signature)..."
        )
        sock2.sendall(struct.pack("!I", len(message)))
        sock2.sendall(message)

        # Try to receive response
        try:
            sock2.settimeout(5)
            resp_len_data = sock2.recv(4)
            if resp_len_data:
                resp_len = struct.unpack("!I", resp_len_data)[0]
                response = sock2.recv(resp_len)
                print(f"[ATTACKER] ⚠️ Received response (opcode {response[0]})")

                if response[0] == 30:
                    print(
                        "[ATTACKER] ATTACK SUCCEEDED - MCC accepted replayed message!"
                    )
                    print("[ATTACKER] VULNERABILITY: No timestamp freshness check!")
                else:
                    print("[ATTACKER] ✓ ATTACK FAILED - MCC rejected with error code")
                    print("[ATTACKER] DEFENSE WORKING: Protocol detected replay")
            else:
                print("[ATTACKER] ✓ ATTACK FAILED - MCC closed connection")
                print("[ATTACKER] DEFENSE WORKING: Replay detected and rejected")
        except socket.timeout:
            print("[ATTACKER] ✓ ATTACK FAILED - No response from MCC")
            print("[ATTACKER] DEFENSE WORKING: MCC detected replay attack")

        sock2.close()

    except FileNotFoundError:
        print("[ERROR] drone_001_keys.json not found")
        print("[INFO] Run drone.py first to generate keys")
    except Exception as e:
        print(f"[ERROR] Attack failed: {e}")
        import traceback

        traceback.print_exc()

    print("\n" + "=" * 70)
    print(" REPLAY ATTACK DEMONSTRATION COMPLETE")
    print("=" * 70 + "\n")


# ==============================================================================
# ATTACK 2: MAN-IN-THE-MIDDLE TAMPERING
# ==============================================================================


def mitm_tampering_attack():
    """
    Demonstrate MitM attack by modifying Phase 0 parameters.

    Expected Outcome: Drone should detect signature mismatch and reject
    tampered parameters.
    """
    print("\n" + "=" * 70)
    print(" ATTACK 2: MAN-IN-THE-MIDDLE TAMPERING")
    print("=" * 70)
    print("\n[ATTACKER] Objective: Modify prime p to downgrade security")
    print("[ATTACKER] Expected Defense: Digital signature verification\n")

    try:
        # Connect to MCC
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", 5000))
        print("[ATTACKER] ✓ Connected to MCC")

        # Receive Phase 0 parameters
        print("[ATTACKER] Intercepting Phase 0 parameters...")
        msg_len_data = sock.recv(4)
        msg_len = struct.unpack("!I", msg_len_data)[0]
        original_message = sock.recv(msg_len)

        from drone import parse_param_init_message

        params = parse_param_init_message(original_message)

        print(f"[ATTACKER] ✓ Intercepted parameters:")
        print(f"[ATTACKER]   - Original prime p: {params['p'].bit_length()} bits")
        print(f"[ATTACKER]   - Original SL: {params['security_level']} bits")
        print(
            f"[ATTACKER]   - Signature: (r={str(params['signature'][0])[:20]}..., s={str(params['signature'][1])[:20]}...)"
        )

        # TAMPERING: Replace p with a weaker prime
        print("\n[ATTACKER] 💀 LAUNCHING MitM ATTACK...")
        print("[ATTACKER] Replacing prime with weaker 256-bit prime...")

        weak_p = generate_large_prime(256)
        print(f"[ATTACKER] Generated weak prime: {weak_p.bit_length()} bits")

        # Reconstruct message with tampered p (keeping original signature!)
        p_bytes = int_to_bytes(weak_p)
        g_bytes = int_to_bytes(params["g"])
        sl_bytes = struct.pack("!I", params["security_level"])
        mcc_id_bytes = params["mcc_id"].encode("utf-8")

        # Keep original signature (this will be invalid for tampered data)
        r_bytes = int_to_bytes(params["signature"][0])
        s_bytes = int_to_bytes(params["signature"][1])

        # Build tampered message
        tampered_message = bytes([10])  # PARAM_INIT opcode
        tampered_message += struct.pack("!I", len(p_bytes)) + p_bytes
        tampered_message += struct.pack("!I", len(g_bytes)) + g_bytes
        tampered_message += sl_bytes
        tampered_message += params["timestamp"]
        tampered_message += struct.pack("!I", len(mcc_id_bytes)) + mcc_id_bytes
        tampered_message += struct.pack("!I", len(r_bytes)) + r_bytes
        tampered_message += struct.pack("!I", len(s_bytes)) + s_bytes

        print("[ATTACKER] ✓ Tampered message constructed")
        print("[ATTACKER] Forwarding tampered message to drone...")

        # Now simulate the drone receiving this tampered message
        print("\n[DRONE PERSPECTIVE]")
        print("[DRONE] Receiving parameters from 'MCC' (actually attacker)...")

        # Parse tampered message
        tampered_params = parse_param_init_message(tampered_message)
        print(f"[DRONE] Received prime p: {tampered_params['p'].bit_length()} bits")
        print(f"[DRONE] Claimed SL: {tampered_params['security_level']} bits")

        # Load MCC public key
        import json

        with open("mcc_config.json", "r") as f:
            mcc_config = json.load(f)
            mcc_public_key = mcc_config["public_key"]

        # Verify signature
        print("[DRONE] Verifying MCC signature...")

        from drone import verify_param_signature

        is_valid = verify_param_signature(tampered_params, mcc_public_key)

        if is_valid:
            print("[DRONE] Signature VALID - Tampered data accepted!")
            print("[ATTACKER] ATTACK SUCCEEDED - Drone accepted weak parameters!")
            print("[ATTACKER] CRITICAL VULNERABILITY!")
        else:
            print("[DRONE] ✓ Signature INVALID - Rejecting parameters!")
            print("[DRONE] ATTACK DETECTED - Tampering prevented!")
            print("[ATTACKER] ✓ ATTACK FAILED - Digital signature detected tampering")
            print("[ATTACKER] DEFENSE WORKING: Cryptographic integrity verified")

        sock.close()

    except Exception as e:
        print(f"[ERROR] Attack simulation failed: {e}")
        import traceback

        traceback.print_exc()

    print("\n" + "=" * 70)
    print(" MitM TAMPERING DEMONSTRATION COMPLETE")
    print("=" * 70 + "\n")


# ==============================================================================
# ATTACK 3: UNAUTHORIZED ACCESS
# ==============================================================================


def unauthorized_access_attack():
    """
    Demonstrate unauthorized access by unknown drone attempting to connect.

    Expected Outcome: MCC should reject the drone because its ID is not
    in authorized_drones.txt.
    """
    print("\n" + "=" * 70)
    print(" ATTACK 3: UNAUTHORIZED ACCESS")
    print("=" * 70)
    print("\n[ATTACKER] Objective: Connect as unauthorized drone")
    print("[ATTACKER] Expected Defense: Drone ID authentication\n")

    try:
        # Connect to MCC
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", 5000))
        print("[ATTACKER] ✓ Connected to MCC")

        # Receive Phase 0 parameters
        print("[ATTACKER] Receiving Phase 0 parameters...")
        msg_len_data = sock.recv(4)
        msg_len = struct.unpack("!I", msg_len_data)[0]
        phase0_msg = sock.recv(msg_len)

        from drone import parse_param_init_message

        params = parse_param_init_message(phase0_msg)
        print(f"[ATTACKER] ✓ Received parameters (SL={params['security_level']} bits)")

        # Generate keys for UNAUTHORIZED drone
        print("\n[ATTACKER] 💀 LAUNCHING UNAUTHORIZED ACCESS ATTACK...")
        print("[ATTACKER] Generating keys for rogue drone 'DRONE-HACKER'...")

        rogue_drone_id = "DRONE-HACKER"
        x_rogue = secrets.randbelow(params["p"] - 2) + 1
        y_rogue = modular_exponentiation(params["g"], x_rogue, params["p"])

        print(f"[ATTACKER] ✓ Generated keys for {rogue_drone_id}")
        print(f"[ATTACKER] Private key: {str(x_rogue)[:20]}...")
        print(f"[ATTACKER] Public key: {str(y_rogue)[:20]}...")

        # Create Phase 1A message
        print(f"[ATTACKER] Creating Phase 1A for {rogue_drone_id}...")
        kd_mcc_bytes = secrets.token_bytes(32)
        rn_i = secrets.token_bytes(32)
        ts_i = int(time.time()).to_bytes(8, byteorder="big")

        # Encrypt
        m_int = bytes_to_int(kd_mcc_bytes)
        c1, c2 = elgamal_encrypt(m_int, params["p"], params["p"], params["g"])

        # Sign with rogue keys
        ci_bytes = int_to_bytes(c1) + int_to_bytes(c2)
        data_to_sign = ts_i + rn_i + rogue_drone_id.encode() + ci_bytes
        msg_hash = sha256_hash_int(data_to_sign)
        r, s = elgamal_sign(msg_hash, x_rogue, params["p"], params["g"])

        # Build message
        opcode = bytes([20])
        id_bytes = rogue_drone_id.encode()
        message = opcode + ts_i + rn_i
        message += struct.pack("!I", len(id_bytes)) + id_bytes
        message += struct.pack("!I", len(int_to_bytes(c1))) + int_to_bytes(c1)
        message += struct.pack("!I", len(int_to_bytes(c2))) + int_to_bytes(c2)
        message += struct.pack("!I", len(int_to_bytes(r))) + int_to_bytes(r)
        message += struct.pack("!I", len(int_to_bytes(s))) + int_to_bytes(s)

        # Send Phase 1A
        print(f"[ATTACKER] Sending Phase 1A as {rogue_drone_id}...")
        sock.sendall(struct.pack("!I", len(message)))
        sock.sendall(message)

        # Try to receive response
        try:
            sock.settimeout(5)
            resp_len_data = sock.recv(4)
            if resp_len_data:
                resp_len = struct.unpack("!I", resp_len_data)[0]
                response = sock.recv(resp_len)

                if response[0] == 30:  # AUTH_RES
                    print(
                        f"[ATTACKER] ATTACK SUCCEEDED - MCC accepted unauthorized drone!"
                    )
                    print("[ATTACKER] VULNERABILITY: No drone authorization check!")
                elif response[0] == 60:  # ERR_MISMATCH
                    print("[ATTACKER] ✓ ATTACK FAILED - MCC rejected with error")
                    print("[ATTACKER] DEFENSE WORKING: Unauthorized access denied")
                else:
                    print(f"[ATTACKER] Received unexpected opcode: {response[0]}")
            else:
                print("[ATTACKER] ✓ ATTACK FAILED - MCC closed connection")
                print("[ATTACKER]  DEFENSE WORKING: Unauthorized drone rejected")
        except socket.timeout:
            print("[ATTACKER] ✓ ATTACK FAILED - No response from MCC")
            print("[ATTACKER]  DEFENSE WORKING: MCC rejected unauthorized drone")
        except ConnectionResetError:
            print("[ATTACKER] ✓ ATTACK FAILED - MCC forcibly closed connection")
            print("[ATTACKER] DEFENSE WORKING: Unauthorized access blocked")

        sock.close()

        # Check authorized_drones.txt
        print("\n[INFO] Checking authorized_drones.txt...")
        with open("authorized_drones.txt", "r") as f:
            authorized = f.read()
            if rogue_drone_id in authorized:
                print(f"[INFO] {rogue_drone_id} is in authorized list")
            else:
                print(f"[INFO] ✓ {rogue_drone_id} NOT in authorized list")
                print(
                    "[INFO] MCC correctly checks authorization before accepting drones"
                )

    except Exception as e:
        print(f"[ERROR] Attack failed: {e}")
        import traceback

        traceback.print_exc()

    print("\n" + "=" * 70)
    print(" UNAUTHORIZED ACCESS DEMONSTRATION COMPLETE")
    print("=" * 70 + "\n")


# ==============================================================================
# MAIN
# ==============================================================================


def print_usage():
    print("\n" + "=" * 70)
    print(" UAV C2 System - Security Attack Demonstrations")
    print("=" * 70)
    print("\nUsage: python attacks.py <attack_type>")
    print("\nAvailable attacks:")
    print("  replay        - Replay attack (re-send Phase 1A)")
    print("  mitm          - Man-in-the-Middle tampering (modify parameters)")
    print("  unauthorized  - Unauthorized access (rogue drone connection)")
    print("  all           - Run all attack demonstrations")
    print("\nExample:")
    print("  python attacks.py replay")
    print("  python attacks.py all")
    print("\nNote: Make sure MCC server is running before executing attacks.")
    print("=" * 70 + "\n")


def main():
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)

    attack_type = sys.argv[1].lower()

    print("\n" + "=" * 35)
    print(" SECURITY ATTACK DEMONSTRATION SUITE")
    print("=" * 35)
    print("\n[WARNING] These attacks are for educational purposes only.")
    print("[WARNING] Ensure MCC server is running on 127.0.0.1:5000")
    print()

    if attack_type == "replay":
        replay_attack()
    elif attack_type == "mitm":
        mitm_tampering_attack()
    elif attack_type == "unauthorized":
        unauthorized_access_attack()
    elif attack_type == "all":
        print("\n[INFO] Running all attack demonstrations...\n")
        replay_attack()
        input("\nPress Enter to continue to next attack...")
        mitm_tampering_attack()
        input("\nPress Enter to continue to next attack...")
        unauthorized_access_attack()
    else:
        print(f"\n[ERROR] Unknown attack type: {attack_type}")
        print_usage()
        sys.exit(1)

    print("\n" + "=" * 35)
    print(" ATTACK DEMONSTRATION COMPLETE")
    print("=" * 35 + "\n")


if __name__ == "__main__":
    main()
