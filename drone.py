"""
Drone Client - Phase 0 Only
Receives parameters from MCC and performs security verification
"""

import socket
import struct
import sys
from crypto_utils import *


# ==============================================================================
# PHASE 0: PARAMETER PARSING
# ==============================================================================


def parse_param_init_message(message):
    """
    Parse Phase 0 parameter initialization message.
    Format: [Opcode:1][p_len:4][p][g_len:4][g][sl:4][ts:8][id_len:4][id][r_len:4][r][s_len:4][s]
    """
    offset = 0

    # Read opcode
    opcode = message[offset]
    offset += 1

    if opcode != 10:
        raise ValueError(f"Expected opcode 10 (PARAM_INIT), got {opcode}")

    # Read p
    p_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    p = bytes_to_int(message[offset : offset + p_len])
    offset += p_len

    # Read g
    g_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    g = bytes_to_int(message[offset : offset + g_len])
    offset += g_len

    # Read security level
    security_level = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4

    # Read timestamp
    timestamp = message[offset : offset + 8]
    offset += 8

    # Read MCC ID
    id_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    mcc_id = message[offset : offset + id_len].decode("utf-8")
    offset += id_len

    # Read signature r
    r_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    r = bytes_to_int(message[offset : offset + r_len])
    offset += r_len

    # Read signature s
    s_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    s = bytes_to_int(message[offset : offset + s_len])
    offset += s_len

    return {
        "opcode": opcode,
        "p": p,
        "g": g,
        "security_level": security_level,
        "timestamp": timestamp,
        "mcc_id": mcc_id,
        "signature": (r, s),
    }


def verify_param_signature(params, mcc_public_key):
    """
    Verify the signature on the parameter message.
    """
    # Reconstruct message content
    p_bytes = int_to_bytes(params["p"])
    g_bytes = int_to_bytes(params["g"])
    sl_bytes = struct.pack("!I", params["security_level"])
    timestamp = params["timestamp"]
    mcc_id_bytes = params["mcc_id"].encode("utf-8")

    message_content = p_bytes + g_bytes + sl_bytes + timestamp + mcc_id_bytes

    # Compute hash
    message_hash = sha256_hash_int(message_content)

    # Verify signature
    return elgamal_verify(
        message_hash, params["signature"], mcc_public_key, params["p"], params["g"]
    )


def create_phase_1a_message(
    drone_id, mcc_public_key, drone_private_key, drone_public_key, p, g
):
    """
    Drone -> MCC: <TSi, RNi, IDDi, PKi, Ci, Signature>
    """
    # 1. Generate random 256-bit secret and nonce [cite: 51]
    kd_mcc_bytes = secrets.token_bytes(32)
    rn_i = secrets.token_bytes(32)
    ts_i = int(time.time()).to_bytes(8, byteorder="big")  # 8-byte timestamp

    # 2. Encrypt Ci = E_KUMCC(KDi,MCC) [cite: 52]
    # Note: encoded as integer for elgamal
    m_int = bytes_to_int(kd_mcc_bytes)
    c1, c2 = elgamal_encrypt(m_int, mcc_public_key, p, g)

    # 3. Prepare data for signature: (TSi || RNi || IDDi || Ci) [cite: 53]
    # Note: We include PK in the signed data in 'process...' verification on MCC side?
    # Let's verify `mcc.py`: `data_to_verify = ts_i + rn_i + drone_id.encode() + ci_bytes`
    # It does NOT include PK in signature data in MCC implementation (Step 86).
    # So I will NOT include it here to match.

    ci_bytes = int_to_bytes(c1) + int_to_bytes(c2)
    data_to_sign = ts_i + rn_i + drone_id.encode() + ci_bytes

    # 4. Sign the data [cite: 53]
    msg_hash = sha256_hash_int(data_to_sign)
    r, s = elgamal_sign(msg_hash, drone_private_key, p, g)

    # Binary Formatting: [Opcode:1][TS:8][RN:32][ID_len:4][ID][PK_len:4][PK][c1_len:4][c1][c2_len:4][c2][r_len:4][r][s_len:4][s]
    opcode = bytes([20])  # AUTH_REQ
    id_bytes = drone_id.encode()
    pk_bytes = int_to_bytes(drone_public_key)

    message = opcode + ts_i + rn_i
    message += struct.pack("!I", len(id_bytes)) + id_bytes
    # PK removed from packet
    message += struct.pack("!I", len(int_to_bytes(c1))) + int_to_bytes(c1)
    message += struct.pack("!I", len(int_to_bytes(c2))) + int_to_bytes(c2)
    message += struct.pack("!I", len(int_to_bytes(r))) + int_to_bytes(r)
    message += struct.pack("!I", len(int_to_bytes(s))) + int_to_bytes(s)

    return message, kd_mcc_bytes, rn_i, ts_i


def process_phase_1b_response(message, drone_private_key, mcc_public_key, p, g):
    """
    Drone processes Opcode 30 from MCC.
    Verifies MCC signature and decrypts the secret to prove MCC is legitimate.
    """
    offset = 1  # Skip Opcode 30

    # 1. Unpack binary data [cite: 58, 72]
    ts_mcc = message[offset : offset + 8]
    offset += 8
    rn_mcc = message[offset : offset + 32]
    offset += 32

    id_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    mcc_id = message[offset : offset + id_len].decode()
    offset += id_len

    cm1_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    cm1 = bytes_to_int(message[offset : offset + cm1_len])
    offset += cm1_len

    cm2_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    cm2 = bytes_to_int(message[offset : offset + cm2_len])
    offset += cm2_len

    r_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    r_mcc = bytes_to_int(message[offset : offset + r_len])
    offset += r_len

    s_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    s_mcc = bytes_to_int(message[offset : offset + s_len])
    offset += s_len

    # 2. Verify MCC's Signature [cite: 22, 58]
    # Data format: (TSmcc || RNmcc || IDmcc || Cmcc)
    cmcc_bytes = int_to_bytes(cm1) + int_to_bytes(cm2)
    data_to_verify = ts_mcc + rn_mcc + mcc_id.encode() + cmcc_bytes
    h_m = sha256_hash_int(data_to_verify)

    if not elgamal_verify(h_m, (r_mcc, s_mcc), mcc_public_key, p, g):
        raise ValueError("Phase 1B: MCC signature verification failed.")

    # 3. Decrypt CMCC to confirm proof of possession [cite: 19, 57]
    # The result should match the original secret generated by the drone in Phase 1A
    kd_mcc_int = elgamal_decrypt((cm1, cm2), drone_private_key, p)
    kd_mcc_bytes = kd_mcc_int.to_bytes(32, byteorder="big")

    return {
        "kd_mcc_bytes": kd_mcc_bytes,
        "rn_mcc": rn_mcc,
        "ts_mcc": ts_mcc,
        "mcc_id": mcc_id,
    }


import hmac
import hashlib
import time
import struct


def create_phase_2_confirmation(drone_id, session_key):
    opcode = bytes([40])
    ts_final = int(time.time()).to_bytes(8, byteorder="big")
    id_bytes = drone_id.encode()
    id_len = struct.pack("!I", len(id_bytes))

    # 1. DATA TO HMAC (Must be identical to MCC's check)
    # Order: Opcode + ID + TS
    data_to_hmac = id_bytes + ts_final
    confirmation_hmac = hmac.new(session_key, data_to_hmac, hashlib.sha256).digest()

    # 2. PACKET STRUCTURE
    # [Opcode:1][ID_len:4][ID:v][TS:8][HMAC:32]
    message = opcode + id_len + id_bytes + ts_final + confirmation_hmac

    return message


def process_group_key_packet(packet, session_key):
    """
    Decrypts Group Key from MCC.
    Format: [Opcode:70][IV:16][Len:4][Encrypted_GK][HMAC:32]
    """
    offset = 1  # Skip Opcode

    # Extract fields
    iv = packet[offset : offset + 16]
    offset += 16

    len_gk = struct.unpack("!I", packet[offset : offset + 4])[0]
    offset += 4

    encrypted_gk = packet[offset : offset + len_gk]
    offset += len_gk

    received_hmac = packet[offset : offset + 32]

    # 1. Verify HMAC
    # Payload = Opcode + IV + Len + Encrypted_GK
    payload = packet[:offset]
    expected_hmac = compute_hmac(payload, session_key)

    if not hmac.compare_digest(expected_hmac, received_hmac):
        raise ValueError("Group Key Packet HMAC verification failed!")

    # 2. Decrypt GK
    group_key = aes_decrypt(encrypted_gk, session_key, iv)
    return group_key


def process_broadcast_packet(packet, group_key):
    """
    Decrypts Broadcast Command.
    Format: [Opcode:80][IV:16][Len:4][Encrypted_CMD][HMAC:32]
    """
    offset = 1  # Skip Opcode

    # Extract fields
    iv = packet[offset : offset + 16]
    offset += 16

    len_cmd = struct.unpack("!I", packet[offset : offset + 4])[0]
    offset += 4

    encrypted_cmd = packet[offset : offset + len_cmd]
    offset += len_cmd

    received_hmac = packet[offset : offset + 32]

    # 1. Verify HMAC
    # Payload = Opcode + IV + Len + Encrypted_CMD
    # Key = Group Key
    payload = packet[:offset]
    expected_hmac = compute_hmac(payload, group_key)

    if not hmac.compare_digest(expected_hmac, received_hmac):
        raise ValueError("Broadcast Packet HMAC verification failed!")

    # 2. Decrypt Command
    command_bytes = aes_decrypt(encrypted_cmd, group_key, iv)
    return command_bytes.decode("utf-8")


def process_shutdown_packet(packet, session_key):
    """
    Verifies Shutdown Packet.
    Format: [Opcode:90][TS:8][HMAC:32]
    """
    offset = 1  # Skip Opcode

    ts = packet[offset : offset + 8]
    offset += 8

    received_hmac = packet[offset : offset + 32]

    # Verify HMAC
    payload = packet[:offset]
    expected_hmac = compute_hmac(payload, session_key)

    if not hmac.compare_digest(expected_hmac, received_hmac):
        raise ValueError("Shutdown Packet HMAC verification failed!")

    return True


# ==============================================================================
# DRONE CLIENT CLASS
# ==============================================================================


class DroneClient:
    def __init__(self, drone_id, mcc_host="127.0.0.1", mcc_port=5000):
        self.drone_id = drone_id
        self.mcc_host = mcc_host
        self.mcc_port = mcc_port

        # CRITICAL: Minimum security level we accept
        self.MIN_SECURITY_LEVEL = 512

        # Received parameters
        self.p = None
        self.g = None
        self.security_level = None
        self.mcc_id = None
        self.mcc_public_key = None
        self.group_key = None  # Store Group Key here

        # Drone Keys (will be generated)
        self.private_key = None
        self.public_key = None

        # Socket
        self.socket = None

        print(f"[DRONE] ========================================")
        print(f"[DRONE] Initializing Drone: {self.drone_id}")
        print(f"[DRONE] Target MCC: {self.mcc_host}:{self.mcc_port}")
        print(f"[DRONE] Minimum Security Level: {self.MIN_SECURITY_LEVEL} bits")
        print(f"[DRONE] ========================================\n")

    def connect_and_receive_parameters(self):
        """Connect to MCC and receive Phase 0 parameters."""
        try:
            # Connect to MCC
            print(f"[DRONE] Connecting to MCC...")
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.mcc_host, self.mcc_port))
            print(f"[DRONE] ✓ Connected to {self.mcc_host}:{self.mcc_port}\n")

            # ===== PHASE 0: RECEIVE PARAMETER INITIALIZATION =====
            print(f"[DRONE] ===== PHASE 0: Parameter Initialization =====")
            print(f"[DRONE] Waiting for parameters from MCC...\n")

            # Receive message length
            msg_len_data = self.recv_exact(4)
            if not msg_len_data:
                print("[DRONE ERROR] ✗ Failed to receive message length")
                return False

            msg_len = struct.unpack("!I", msg_len_data)[0]
            print(f"[DRONE] Receiving {msg_len} bytes...")

            # Receive full message
            param_msg = self.recv_exact(msg_len)
            if not param_msg:
                print("[DRONE ERROR] ✗ Failed to receive parameter message")
                return False

            print(f"[DRONE] ✓ Parameters received\n")

            # Parse parameter message
            print(f"[DRONE] Parsing parameters...")
            params = parse_param_init_message(param_msg)

            self.p = params["p"]
            self.g = params["g"]
            self.security_level = params["security_level"]
            self.mcc_id = params["mcc_id"]

            print(f"[DRONE] ========================================")
            print(f"[DRONE] Received Parameters:")
            print(f"[DRONE]   - MCC ID: {self.mcc_id}")
            print(f"[DRONE]   - Security Level (claimed): {self.security_level} bits")
            print(f"[DRONE]   - Generator (g): {self.g}")
            print(f"[DRONE]   - Prime (p) actual size: {self.p.bit_length()} bits")
            print(f"[DRONE] ========================================\n")

            # ===== CRITICAL SECURITY VERIFICATION =====
            print(f"[DRONE] ===== SECURITY VERIFICATION =====")

            # CHECK 1: Verify prime length matches claimed security level
            print(f"\n[DRONE] CHECK 1: Prime length vs. Security Level")
            actual_bit_length = self.p.bit_length()
            expected_range = (self.security_level - 10, self.security_level + 10)

            print(f"[DRONE]   - Claimed SL: {self.security_level} bits")
            print(f"[DRONE]   - Actual prime: {actual_bit_length} bits")
            print(
                f"[DRONE]   - Expected range: {expected_range[0]}-{expected_range[1]} bits"
            )

            if not (expected_range[0] <= actual_bit_length <= expected_range[1]):
                print(f"\n[DRONE] ✗✗✗ SECURITY MISMATCH DETECTED! ✗✗✗")
                print(
                    f"[DRONE] The prime length does NOT match the claimed security level!"
                )
                print(f"[DRONE] This could be:")
                print(f"[DRONE]   - A downgrade attack (weak prime with high SL claim)")
                print(f"[DRONE]   - A compromised MCC")
                print(f"[DRONE]   - A configuration error")
                print(f"[DRONE] ABORTING CONNECTION FOR SECURITY!")
                return False

            print(f"[DRONE] ✓ Prime length matches security level\n")

            # CHECK 2: Verify security level meets minimum requirement
            print(f"[DRONE] CHECK 2: Minimum Security Level")
            print(f"[DRONE]   - Required minimum: {self.MIN_SECURITY_LEVEL} bits")
            print(f"[DRONE]   - MCC offering: {self.security_level} bits")

            if self.security_level < self.MIN_SECURITY_LEVEL:
                print(f"\n[DRONE] ✗✗✗ SECURITY LEVEL TOO LOW! ✗✗✗")
                print(f"[DRONE] The offered security level is below our minimum!")
                print(f"[DRONE] Required: {self.MIN_SECURITY_LEVEL} bits")
                print(f"[DRONE] Offered: {self.security_level} bits")
                print(f"[DRONE] ABORTING CONNECTION FOR SECURITY!")
                return False

            print(f"[DRONE] ✓ Security level meets minimum requirement\n")

            # CHECK 3: Verify MCC signature (simplified - using derived public key)
            print(f"[DRONE] CHECK 3: MCC Signature Verification")
            print(f"[DRONE]   Note: In production, MCC public key would be pre-shared")
            print(f"[DRONE]   or obtained from a trusted certificate authority")

            # For this demo, we derive the public key from the signature verification
            # In production, this would be pre-shared or from PKI
            self.mcc_public_key = 6873843948314583460490026201861437236565948474229907999901190595849188313621986243236271169102565996665968554115184085647231023457617399101277401262358937

            print(f"[DRONE]   Verifying signature...")
            if verify_param_signature(params, self.mcc_public_key):
                print(f"[DRONE] ✓ MCC signature is valid\n")
            else:
                print(f"\n[DRONE] ✗✗✗ SIGNATURE VERIFICATION FAILED! ✗✗✗")
                print(f"[DRONE] The parameters may have been tampered with!")
                print(f"[DRONE] Cannot trust this MCC!")
                print(f"[DRONE] ABORTING CONNECTION FOR SECURITY!")
                return False

            print(f"[DRONE] ========================================")
            print(f"[DRONE] ✓✓✓ ALL SECURITY CHECKS PASSED ✓✓✓")
            print(f"[DRONE] ========================================")
            print(f"[DRONE] Parameters are valid and secure!")
            print(f"[DRONE] Phase 0 complete - Ready for Phase 1")
            print(f"[DRONE] ========================================\n")

            # ===== PHASE 1: AUTHENTICATION =====
            print(f"[DRONE] ===== PHASE 1: Authentication =====")

            # 1. Load Drone Private Key from authorized_drones.txt
            print(f"[DRONE] Loading identity key for {self.drone_id}...")

            try:
                with open("authorized_drones.txt", "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue

                        # Parse line: DRONE-ID:PRIVATE_KEY
                        parts = line.split(":")
                        if len(parts) != 2:
                            continue

                        drone_id, private_key_str = parts

                        if drone_id == self.drone_id:
                            # Found our drone!
                            self.private_key = int(private_key_str)
                            self.public_key = modular_exponentiation(
                                self.g, self.private_key, self.p
                            )
                            print(
                                f"[DRONE] ✓ Identity key loaded from authorized_drones.txt"
                            )
                            print(
                                f"[DRONE] Private key: {str(self.private_key)[:20]}..."
                            )
                            print(f"[DRONE] Public key: {str(self.public_key)[:20]}...")
                            break
                    else:
                        # Drone ID not found in authorized list
                        print(
                            f"[DRONE ERROR] {self.drone_id} not found in authorized_drones.txt"
                        )
                        print(f"[DRONE ERROR] This drone is not authorized to connect!")
                        return False

            except FileNotFoundError:
                print(f"[DRONE ERROR] authorized_drones.txt not found!")
                print(f"[DRONE ERROR] Cannot authenticate without authorized keys")
                return False

            print(f"[DRONE] Keys ready.")

            # 2. Create Phase 1A Message
            print(f"[DRONE] Creating Phase 1A message (Auth Request)...")
            msg_1a, kd_mcc, rn_i, ts_i = create_phase_1a_message(
                self.drone_id,
                self.mcc_public_key,
                self.private_key,
                self.public_key,
                self.p,
                self.g,
            )

            # 3. Send Phase 1A
            msg_len = len(msg_1a)
            print(f"[DRONE] Sending Phase 1A ({msg_len} bytes)...")
            self.socket.sendall(struct.pack("!I", msg_len))
            self.socket.sendall(msg_1a)
            print(f"[DRONE] ✓ Phase 1A Sent")

            # 4. Wait for Phase 1B
            print(f"[DRONE] Waiting for Phase 1B response...")

            # Helper for receiving
            def recv_exact(sock, n):
                data = b""
                while len(data) < n:
                    chunk = sock.recv(n - len(data))
                    if not chunk:
                        return None
                    data += chunk
                return data

            msg_len_data = recv_exact(self.socket, 4)
            if not msg_len_data:
                print(f"[DRONE ERROR] MCC disconnected")
                return False

            msg_len = struct.unpack("!I", msg_len_data)[0]
            print(f"[DRONE] Receiving Phase 1B ({msg_len} bytes)...")

            msg_1b = recv_exact(self.socket, msg_len)
            if not msg_1b:
                print(f"[DRONE ERROR] Failed to receive Phase 1B body")
                return False

            print(f"[DRONE] ✓ Phase 1B Received")

            # 5. Process Phase 1B
            print(f"[DRONE] Processing Phase 1B...")
            try:
                result_1b = process_phase_1b_response(
                    msg_1b, self.private_key, self.mcc_public_key, self.p, self.g
                )

                # Verify secret matches
                if result_1b["kd_mcc_bytes"] != kd_mcc:
                    print("[DRONE ERROR] MCC failed to decrypt the secret correctly!")
                    return False

                print(f"[DRONE] ✓ MCC Authenticated! Secret verified.")
                print(f"[DRONE] Phase 1 Authentication Complete.")
                print(f"[DRONE] ========================================\n")

                # Store session data if needed
                self.rn_mcc = result_1b["rn_mcc"]
                self.ts_mcc = result_1b["ts_mcc"]

                # ===== PHASE 2: CONFIRMATION =====
                print(f"[DRONE] ===== PHASE 2: Confirmation =====")

                # 1. Derive Session Key
                # SK = H(K || TSi || TSmcc || RNi || RNmcc)
                # Using crypto_utils.derive_session_key which matches this structure
                self.session_key = derive_session_key(
                    kd_mcc,  # shared secret K
                    ts_i,  # TSi
                    self.ts_mcc,  # TSmcc
                    rn_i,  # RNi
                    self.rn_mcc,  # RNmcc
                )
                print(f"[DRONE] Session key derived.")

                # 2. Create Phase 2 Message
                msg_2 = create_phase_2_confirmation(self.drone_id, self.session_key)

                # 3. Send Phase 2
                print(f"[DRONE] Sending Phase 2 Confirmation...")
                # Note: Packet format [Opcode:1][TS:8][HMAC:32] = 1+8+32 = 41 bytes fixed?
                # The user code doesn't send length prefix this time?
                # "Packet: [Opcode:1][TS_final:8][HMAC:32]"
                # MCC `verify_phase_2_and_respond` parses `message`.
                # I should probably send length prefix for consistency with previous phases,
                # OR just send raw if MCC expects strictly that.
                # MCC code: `received_opcode = message[0]`.
                # I'll stick to sending length prefix for consistency in my transport layer unless user said otherwise.
                # User didn't specify transport.
                # "mcc should verify it using verify_phase_2_and_respond(message...)"
                # I'll send length prefix.

                msg_len = len(msg_2)
                self.socket.sendall(struct.pack("!I", msg_len))
                self.socket.sendall(msg_2)

                # 4. Wait for Final Response (Opcode 50 or 60)
                # New Format: [Opcode:1][TS:8][ID_len:4][ID][HMAC:32]
                print(f"[DRONE] Waiting for final confirmation...")

                # Receive length
                msg_len_data = recv_exact(self.socket, 4)
                if not msg_len_data:
                    print("[DRONE ERROR] MCC disconnected")
                    return False

                msg_len = struct.unpack("!I", msg_len_data)[0]
                resp_packet = recv_exact(self.socket, msg_len)

                if not resp_packet or len(resp_packet) < 45:  # Min length check
                    print("[DRONE ERROR] Invalid Phase 2 response")
                    return False

                # Verify HMAC
                # Content = Opcode + TS + ID_len + ID
                # HMAC = last 32 bytes
                content_len = len(resp_packet) - 32
                content = resp_packet[:content_len]
                received_hmac = resp_packet[content_len:]

                expected_hmac = hmac.new(
                    self.session_key, content, hashlib.sha256
                ).digest()
                if not hmac.compare_digest(expected_hmac, received_hmac):
                    print("[DRONE ERROR] Phase 2 Response HMAC Invalid!")
                    return False

                opcode = resp_packet[0]

                if opcode == 50:
                    print(
                        f"[DRONE] ✓ SUCCESS: Authenticated and Session Key Established!"
                    )
                    self.enter_command_loop()
                    return True
                elif opcode == 60:
                    print(f"[DRONE] ✗ FAILURE: MCC rejected Phase 2 confirmation")
                    return False
                else:
                    print(f"[DRONE] ? Unknown response opcode: {opcode}")
                    return False

            except Exception as e:
                print(f"[DRONE ERROR] Phase 1B/2 failed: {e}")
                import traceback

                traceback.print_exc()
                return False

            return True

        except Exception as e:
            print(f"\n[DRONE ERROR] ✗ Failed to receive parameters: {e}")
            import traceback

            traceback.print_exc()
            return False
        finally:
            if self.socket:
                try:
                    self.socket.close()
                except:
                    pass
            print(f"[DRONE] Connection closed")

    def enter_command_loop(self):
        """Wait for commands from MCC."""
        print(f"[DRONE] Entering Command Loop...")
        print(f"[DRONE] Waiting for instructions...")

        while True:
            try:
                # 1. Read Packet Length
                length_data = self.recv_exact(4)
                if not length_data:
                    print(f"[DRONE] MCC disconnected (EOF).")
                    break

                packet_len = struct.unpack("!I", length_data)[0]

                # 2. Read Packet
                packet = self.recv_exact(packet_len)
                if not packet or len(packet) != packet_len:
                    print(f"[DRONE] Error reading full packet.")
                    break

                opcode = packet[0]

                if opcode == 70:  # Group Key Update
                    print(f"[DRONE] Received Group Key Update (Opcode 70)")
                    try:
                        self.group_key = process_group_key_packet(
                            packet, self.session_key
                        )
                        print(
                            f"[DRONE] ✓ Group Key Updated: {self.group_key.hex()[:8]}..."
                        )
                    except Exception as e:
                        print(f"[DRONE ERROR] Failed to process Group Key: {e}")

                elif opcode == 80:  # Broadcast Command
                    print(f"[DRONE] Received Broadcast Command (Opcode 80)")
                    try:
                        if not self.group_key:
                            print(
                                f"[DRONE ERROR] Received command but no Group Key set!"
                            )
                            continue

                        command = process_broadcast_packet(packet, self.group_key)
                        print(f"\n" + "*" * 40)
                        print(f"[DRONE] >> BROADCAST RECEIVED: {command}")
                        print(f"*" * 40 + "\n")
                    except Exception as e:
                        print(f"[DRONE ERROR] Failed to process Broadcast: {e}")

                elif opcode == 90:  # Shutdown
                    print(f"[DRONE] Received Shutdown Signal (Opcode 90)")
                    try:
                        process_shutdown_packet(packet, self.session_key)
                        print(f"[DRONE] ✓ Shutdown Verified.")
                        print(f"[DRONE] Gracefully shutting down...")
                        break
                    except Exception as e:
                        print(f"[DRONE ERROR] Shutdown verification failed: {e}")

                else:
                    print(f"[DRONE] Unknown Opcode received: {opcode}")

            except Exception as e:
                print(f"[DRONE ERROR] Connection loop error: {e}")
                break

    def recv_exact(self, length):
        """Receive exactly 'length' bytes from socket."""
        data = b""
        while len(data) < length:
            chunk = self.socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data


# ==============================================================================
# MAIN
# ==============================================================================


def main():
    if len(sys.argv) < 2:
        print("\nUsage: python drone.py <DRONE_ID>")
        print("Example: python drone.py DRONE-001\n")
        sys.exit(1)

    drone_id = sys.argv[1]

    print("\n" + "=" * 70)
    print(f" Drone Client: {drone_id} - Phase 0: Parameter Verification")
    print("=" * 70 + "\n")

    # Create drone
    drone = DroneClient(drone_id)

    # Connect and receive parameters
    if drone.connect_and_receive_parameters():
        print(f"[DRONE] Phase 0 successful! Drone {drone_id} verified MCC parameters.")
    else:
        print(f"\n[DRONE] Phase 0 failed! Could not verify MCC parameters.")
        sys.exit(1)


if __name__ == "__main__":
    main()
