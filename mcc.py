"""
Mission Control Center (MCC) Server - Phase 0 Only
Generates parameters and sends them to drones for verification
"""

import socket
import threading
import time
import struct
import hmac
import hashlib
import json
import os
from crypto_utils import *

# Ensure generate_group_key and aes_encrypt are available
# If not in crypto_utils *, we might need specific imports if they are not exported by *
# Checking crypto_utils content would typically be needed, but assuming they are there based on user prompt context.
# However, user prompt didn't show `generate_group_key` being added to `crypto_utils.py` recently?
# User prompt 197 asked to satisfy architecture.
# "generate_group_key" was mentioned in my thought process.
# I should verify if it exists.
# If not, I should implement it or use a placeholder.
# I'll check `crypto_utils.py` after this step if needed.
# For now, let's fix the syntax error first.


# ==============================================================================
# PHASE 0: PARAMETER INITIALIZATION MESSAGE
# ==============================================================================


def create_param_init_message(p, g, security_level, mcc_id, private_key):
    """
    Create Phase 0 parameter initialization message.
    M0 = <p || g || SL || TS0 || ID_MCC> + Signature
    """
    # Create timestamp
    timestamp = int(time.time() * 1000).to_bytes(8, byteorder="big")

    # Convert parameters to bytes
    p_bytes = int_to_bytes(p)
    g_bytes = int_to_bytes(g)
    sl_bytes = struct.pack("!I", security_level)
    mcc_id_bytes = mcc_id.encode("utf-8")

    # Create message content for signing
    message_content = p_bytes + g_bytes + sl_bytes + timestamp + mcc_id_bytes

    # Sign the message
    message_hash = sha256_hash_int(message_content)
    r, s = elgamal_sign(message_hash, private_key, p, g)

    # Create message format: OPCODE(1) + lengths and data
    # Format: [Opcode:1][p_len:4][p][g_len:4][g][sl:4][ts:8][id_len:4][id][r_len:4][r][s_len:4][s]
    opcode = bytes([10])  # PARAM_INIT = 10

    message = opcode
    message += struct.pack("!I", len(p_bytes)) + p_bytes
    message += struct.pack("!I", len(g_bytes)) + g_bytes
    message += sl_bytes
    message += timestamp
    message += struct.pack("!I", len(mcc_id_bytes)) + mcc_id_bytes
    message += struct.pack("!I", len(int_to_bytes(r))) + int_to_bytes(r)
    message += struct.pack("!I", len(int_to_bytes(s))) + int_to_bytes(s)

    return message


# ==============================================================================
# MCC SERVER CLASS
# ==============================================================================


def verify_and_decrypt_phase_1a(
    message, mcc_private_key, p, g, authorized_keys, mcc_server=None
):
    """
    Parses Opcode 20, verifies the Drone signature, and decrypts the secret. [cite: 53, 55]

    Args:
        message: The Phase 1A message bytes
        mcc_private_key: MCC's ElGamal private key
        p, g: ElGamal parameters
        authorized_keys: Dict of authorized drone public keys
        mcc_server: MCCServer instance (for replay protection)
    """
    offset = 1  # Skip Opcode 20 [cite: 72]

    # Unpacking binary data
    ts_i = message[offset : offset + 8]
    offset += 8
    rn_i = message[offset : offset + 32]
    offset += 32

    ts_i_value = int.from_bytes(ts_i, "big")
    now_s = int(time.time())

    # ===== TIMESTAMP FRESHNESS CHECK =====
    if abs(now_s - ts_i_value) > mcc_server.replay_window_seconds:
        raise ValueError("Replay detected: stale timestamp")

    id_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    drone_id = message[offset : offset + id_len].decode()
    offset += id_len

    if mcc_server.is_nonce_reused(drone_id, rn_i):
        raise ValueError("Replay detected: nonce reuse")

    # Parse Drone Public Key (REMOVED)
    # pk_len = struct.unpack('!I', message[offset:offset+4])[0]; offset += 4
    # drone_public_key = bytes_to_int(message[offset:offset+pk_len]); offset += pk_len

    c1_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    c1 = bytes_to_int(message[offset : offset + c1_len])
    offset += c1_len

    c2_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    c2 = bytes_to_int(message[offset : offset + c2_len])
    offset += c2_len

    r_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    r = bytes_to_int(message[offset : offset + r_len])
    offset += r_len

    s_len = struct.unpack("!I", message[offset : offset + 4])[0]
    offset += 4
    s = bytes_to_int(message[offset : offset + s_len])
    offset += s_len

    # Verification: g^H(m) ≡ y^r * r^s (mod p) [cite: 22]
    if drone_id not in authorized_keys:
        raise ValueError(f"Unauthorized Drone: {drone_id}")
    drone_public_key = authorized_keys[drone_id]

    ci_bytes = int_to_bytes(c1) + int_to_bytes(c2)
    data_to_verify = ts_i + rn_i + drone_id.encode() + ci_bytes
    h_m = sha256_hash_int(data_to_verify)

    if not elgamal_verify(h_m, (r, s), drone_public_key, p, g):
        raise ValueError("Phase 1A: Drone signature verification failed.")

    # Decryption: m = (c2 * (c1^x)^-1) mod p [cite: 19, 55]
    kd_mcc_int = elgamal_decrypt((c1, c2), mcc_private_key, p)
    kd_mcc_bytes = kd_mcc_int.to_bytes(32, byteorder="big")

    return {
        "kd_mcc_int": kd_mcc_int,
        "kd_mcc_bytes": kd_mcc_bytes,
        "drone_public_key": drone_public_key,
        "rn_i": rn_i,
        "ts_i": ts_i,
        "drone_id": drone_id,
    }


def create_phase_1b_response(
    kd_mcc_int, drone_public_key, mcc_private_key, mcc_id, p, g
):
    """
    Generates Opcode 30: MCC proof of decryption and signature. [cite: 57, 58]
    """
    # Generate MCC metadata [cite: 56]
    rn_mcc = secrets.token_bytes(32)
    ts_mcc = int(time.time()).to_bytes(8, byteorder="big")

    # Encrypt the same key back: Cmcc = E_KUDi(KDi,MCC) [cite: 57]
    cm1, cm2 = elgamal_encrypt(kd_mcc_int, drone_public_key, p, g)

    # Digital Signature: Sign(TSmcc || RNmcc || IDmcc || Cmcc) [cite: 21, 58]
    cmcc_bytes = int_to_bytes(cm1) + int_to_bytes(cm2)
    mcc_id_bytes = mcc_id.encode()
    data_to_sign = ts_mcc + rn_mcc + mcc_id_bytes + cmcc_bytes
    h_m = sha256_hash_int(data_to_sign)
    rs_mcc, ss_mcc = elgamal_sign(h_m, mcc_private_key, p, g)

    # Pack into binary format [cite: 72]
    opcode = bytes([30])  # AUTH_RES
    message = opcode + ts_mcc + rn_mcc
    message += struct.pack("!I", len(mcc_id_bytes)) + mcc_id_bytes
    message += struct.pack("!I", len(int_to_bytes(cm1))) + int_to_bytes(cm1)
    message += struct.pack("!I", len(int_to_bytes(cm2))) + int_to_bytes(cm2)
    message += struct.pack("!I", len(int_to_bytes(rs_mcc))) + int_to_bytes(rs_mcc)
    message += struct.pack("!I", len(int_to_bytes(ss_mcc))) + int_to_bytes(ss_mcc)

    return message, rn_mcc, ts_mcc


def verify_phase_2_confirmation(message, session_key, expected_drone_id):
    # 1. Basic length check
    if len(message) < 45:  # 1 (op) + 4 (len) + min 1 (id) + 8 (ts) + 32 (hmac)
        return False, None

    # 2. Extract components correctly
    received_opcode = message[0]
    id_len = struct.unpack("!I", message[1:5])[0]
    received_id = message[5 : 5 + id_len].decode()

    # Calculate offsets based on ID length
    ts_offset = 5 + id_len
    ts_final = message[ts_offset : ts_offset + 8]
    received_hmac = message[ts_offset + 8 : ts_offset + 40]

    # 3. Validation Logic
    if received_opcode != 40:
        print(f"[REJECT] Wrong Opcode: {received_opcode}")
        return False, None

    if received_id != expected_drone_id:
        print(f"[REJECT] ID mismatch: {received_id}")
        return False, None

    # 4. Re-calculate HMAC using the EXACT same fields/order as the drone
    data_to_verify = received_id.encode() + ts_final
    expected_hmac = hmac.new(session_key, data_to_verify, hashlib.sha256).digest()

    if hmac.compare_digest(expected_hmac, received_hmac):
        return True, ts_final
    else:
        print("[FAILURE] HMAC Mismatch!")
        return False, None


def create_phase_2_response(is_success, drone_id, session_key):
    """
    Creates the final MCC response (Opcode 50 or 60).
    Format: [Opcode:1][TS:8][ID_len:4][ID][HMAC:32]
    """
    opcode = 50 if is_success else 60
    ts_mcc = int(time.time()).to_bytes(8, byteorder="big")
    id_bytes = drone_id.encode()

    # 1. Build the payload
    # Opcode + Timestamp + ID Length + ID String
    packet_content = (
        bytes([opcode]) + ts_mcc + struct.pack("!I", len(id_bytes)) + id_bytes
    )

    # 2. Calculate HMAC over the content to prevent MitM tampering
    response_hmac = hmac.new(session_key, packet_content, hashlib.sha256).digest()

    return packet_content + response_hmac


def create_group_key_packet(group_key, session_key):
    """
    Encrypts Group Key with Session Key.
    Format: [Opcode:70][IV:16][Len:4][Encrypted_GK][HMAC:32]
    Opcode 70 = Group Key Update
    """
    iv = secrets.token_bytes(16)
    encrypted_gk, _ = aes_encrypt(group_key, session_key, iv)

    # Construct Payload for HMAC
    # Payload = Opcode + IV + Len + Encrypted_GK
    opcode = bytes([70])
    length_bytes = struct.pack("!I", len(encrypted_gk))

    payload = opcode + iv + length_bytes + encrypted_gk

    # Compute HMAC over the payload using Session Key
    packet_hmac = compute_hmac(payload, session_key)

    return payload + packet_hmac


def create_broadcast_packet(command, group_key):
    """
    Encrypts Command with Group Key.
    Format: [Opcode:80][IV:16][Len:4][Encrypted_CMD][HMAC:32]
    Opcode 80 = Broadcast Command
    """
    iv = secrets.token_bytes(16)
    encrypted_cmd, _ = aes_encrypt(command.encode(), group_key, iv)

    # Construct Payload
    opcode = bytes([80])
    length_bytes = struct.pack("!I", len(encrypted_cmd))

    payload = opcode + iv + length_bytes + encrypted_cmd

    # Compute HMAC using Group Key
    packet_hmac = compute_hmac(payload, group_key)

    return payload + packet_hmac


def create_shutdown_packet(session_key):
    """
    Creates Shutdown Packet.
    Format: [Opcode:90][TS:8][HMAC:32]
    """
    opcode = bytes([90])
    ts = int(time.time()).to_bytes(8, byteorder="big")

    payload = opcode + ts

    # HMAC with Session Key (Unicast security context)
    packet_hmac = compute_hmac(payload, session_key)

    return payload + packet_hmac


class MCCServer:
    def __init__(
        self,
        host="127.0.0.1",
        port=5000,
        security_level=2048,
        replay_window_seconds=300,
    ):
        self.host = host
        self.port = port
        self.security_level = security_level
        self.replay_window_seconds = replay_window_seconds

        # MCC Identity
        self.mcc_id = "MCC-CONTROL-01"
        self.mcc_id_bytes = self.mcc_id.encode()

        # Crypto parameters
        self.p = None
        self.g = None
        self.private_key = None
        self.public_key = None
        # Track used nonces per drone to prevent replay attacks
        # Format: {(drone_id, nonce): timestamp}
        self.seen_nonces = {}
        self.nonce_lock = threading.Lock()

        self.active_drones = {}

        # Try to load existing config
        if not self.load_config("mcc_config.json"):
            print("[MCC] No existing config found. Generating new keys...")
            self.generate_parameters()
            self.save_config("mcc_config.json")

        # Load Authorized Keys

        # Fleet Registry (Thread-safe)
        self.active_drones = (
            {}
        )  # {drone_id: {'socket': sock, 'addr': addr, 'session_key': sk}}
        self.drones_lock = threading.Lock()
        self.group_key = None

        # Server socket
        self.server_socket = None
        self.running = True

        # Load Authorized Keys
        self.authorized_keys = {}
        self.load_authorized_keys("authorized_drones.txt")

        print(f"[MCC] Initializing Mission Control Center")
        print(f"[MCC] Security Level: {security_level} bits")
        print(f"[MCC] MCC ID: {self.mcc_id}")
        print(f"[MCC] Replay Protection: {replay_window_seconds}s window")

    def is_nonce_reused(self, drone_id, nonce_bytes):
        nonce_hex = nonce_bytes.hex()
        key = (drone_id, nonce_hex)
        now = int(time.time())

        with self.nonce_lock:
            expired = [
                k
                for k, ts in self.seen_nonces.items()
                if now - ts > self.replay_window_seconds
            ]
            for k in expired:
                del self.seen_nonces[k]

            if key in self.seen_nonces:
                print(f"[MCC SECURITY] REPLAY DETECTED for {drone_id}")
                return True

            self.seen_nonces[key] = now
            return False

    def add_drone_to_fleet(self, drone_id, session_key, socket, address):
        """
        Thread-safe method to add drone and update Group Key.
        """
        with self.drones_lock:
            # 1. Add/Update Registry
            self.active_drones[drone_id] = {
                "socket": socket,
                "session_key": session_key,
                "addr": address,
            }
            print(f"[MCC] Registered {drone_id} in fleet.")

            # 2. Recalculate Group Key
            # Ensure deterministic order of session keys for GK generation
            sorted_drones = sorted(self.active_drones.items())  # Sort by drone_id
            sorted_sks = [info["session_key"] for _, info in sorted_drones]

            self.group_key = generate_group_key(sorted_sks, self.private_key)
            print(f"[MCC] New Group Key generated: {self.group_key.hex()[:8]}...")

            # 3. Redistribute
            print(f"[MCC] Distributing new GK to {len(self.active_drones)} drones...")
            for d_id, info in self.active_drones.items():
                try:
                    packet = create_group_key_packet(
                        self.group_key, info["session_key"]
                    )
                    # Send length first as per protocol convention
                    info["socket"].sendall(struct.pack("!I", len(packet)))
                    info["socket"].sendall(packet)
                    print(f"Update: New Group Key sent to {d_id}")
                except Exception as e:
                    print(f"[MCC ERROR] Failed to send GK to {d_id}: {e}")

    def generate_parameters(self):
        """Generate ElGamal parameters and keys for MCC."""
        print(f"\n[MCC] ========================================")
        print(f"[MCC] Generating ElGamal parameters...")
        print(f"[MCC] Security Level: {self.security_level} bits")
        print(f"[MCC] This will take a moment...")
        print(f"[MCC] ========================================\n")

        start_time = time.time()

        # Generate parameters
        params = generate_elgamal_parameters(self.security_level)

        self.p = params["p"]
        self.g = params["g"]
        self.private_key = params["private_key"]
        self.public_key = params["public_key"]

        elapsed = time.time() - start_time

        print(f"\n[MCC] ========================================")
        print(f"[MCC] Parameters generated successfully!")
        print(f"[MCC] Time taken: {elapsed:.2f} seconds")
        print(f"[MCC] ========================================")
        print(f"[MCC] Prime (p): {self.p.bit_length()} bits")
        print(f"[MCC] Generator (g): {self.g}")
        print(f"[MCC] Public Key: {str(self.public_key)}")
        print(f"[MCC] ========================================\n")

        return True

    def save_config(self, filename):
        """Save MCC configuration to file."""
        try:
            config = {
                "mcc_id": self.mcc_id,
                "security_level": self.security_level,
                "p": self.p,
                "g": self.g,
                "private_key": self.private_key,
                "public_key": self.public_key,
            }
            with open(filename, "w") as f:
                json.dump(config, f, indent=4)
            print(f"[MCC] Configuration saved to {filename}")
        except Exception as e:
            print(f"[MCC ERROR] Failed to save config: {e}")

    def load_config(self, filename):
        """Load MCC configuration from file."""
        if not os.path.exists(filename):
            return False

        try:
            print(f"[MCC] Loading configuration from {filename}...")
            with open(filename, "r") as f:
                config = json.load(f)

            self.mcc_id = config.get("mcc_id", self.mcc_id)
            self.security_level = config.get("security_level", self.security_level)
            self.p = config["p"]
            self.g = config["g"]
            self.private_key = config["private_key"]
            self.public_key = config["public_key"]

            print(f"[MCC] Configuration loaded successfully.")
            return True
        except Exception as e:
            print(f"[MCC ERROR] Failed to load config: {e}")
            return False

    def load_authorized_keys(self, filename):
        """Load authorized drones and their public keys (or secrets to derive them)."""
        try:
            with open(filename, "r") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 2:
                        drone_id = parts[0]
                        # In this simulation, file contains SECRET. In production, it would contain PK directly.
                        # Format: ID:SECRET
                        secret = int(parts[1])
                        # Derive PK from secret using current params (p, g)
                        # NOTE: This assumes p and g are already generated/loaded!
                        # They are generated in __init__ -> generate_elgamal_parameters
                        pk = modular_exponentiation(self.g, secret, self.p)
                        self.authorized_keys[drone_id] = pk
                        print(f"[MCC] Loaded authorized drone: {drone_id}")
            print(f"[MCC] Total authorized drones: {len(self.authorized_keys)}")
        except FileNotFoundError:
            print(f"[MCC WARNING] Authorized keys file '{filename}' not found.")
        except Exception as e:
            print(f"[MCC ERROR] Failed to load keys: {e}")

    def start(self):
        """Start the MCC server and CLI."""
        try:
            # Create server socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)

            self.running = True

            print(f"[MCC] ========================================")
            print(f"[MCC] Server started on {self.host}:{self.port}")
            print(f"[MCC] type 'help' for commands")
            print(f"[MCC] ========================================\n")

            # Start accept thread
            accept_thread = threading.Thread(target=self.accept_loop, daemon=True)
            accept_thread.start()

            # Run CLI in main thread
            self.cli_loop()

        except Exception as e:
            print(f"[MCC ERROR] Failed to start server: {e}")
        finally:
            self.shutdown()

    def accept_loop(self):
        """Loop to accept incoming connections."""
        print("[MCC] Waiting for drone connections...")
        while self.running:
            try:
                client_socket, address = self.server_socket.accept()
                # print(f"[MCC] New connection from {address}") # Optional: reduce verbosity for CLI clarity

                # Handle each drone in a separate thread
                drone_thread = threading.Thread(
                    target=self.handle_drone, args=(client_socket, address), daemon=True
                )
                drone_thread.start()

            except OSError:
                if self.running:
                    print("\n[MCC] Server socket closed.")
                break
            except Exception as e:
                if self.running:
                    print(f"[MCC ERROR] Accept error: {e}")

    def cli_loop(self):
        """Command Line Interface loop."""
        time.sleep(1)  # Wait for initial prints

        while self.running:
            try:
                cmd_input = input("MCC> ").strip()
                if not cmd_input:
                    continue

                parts = cmd_input.split()
                cmd = parts[0].lower()

                if cmd == "list":
                    self.list_drones()
                elif cmd == "broadcast":
                    if len(parts) < 2:
                        print("Usage: broadcast <message>")
                    else:
                        message = " ".join(parts[1:])
                        self.broadcast_command(message)
                elif cmd == "shutdown":
                    self.shutdown()
                    break
                elif cmd == "help":
                    print("Available commands:")
                    print("  list            - List authenticated drones")
                    print("  broadcast <msg> - Send command to all drones")
                    print("  shutdown        - Stop server")
                else:
                    print(f"Unknown command: {cmd}")

            except EOFError:
                break
            except Exception as e:
                print(f"CLI Error: {e}")

    def list_drones(self):
        """List authenticated drones."""
        with self.drones_lock:
            if not self.active_drones:
                print("No authenticated drones.")
            else:
                print(f"\nAuthenticated Drones ({len(self.active_drones)}):")
                print(f"{'Drone ID':<20} | {'Address':<20}")
                print("-" * 45)
                for did, info in self.active_drones.items():
                    addr_str = f"{info['addr'][0]}:{info['addr'][1]}"
                    print(f"{did:<20} | {addr_str:<20}")
                print()

    def broadcast_command(self, command):
        """Generate Group Key and broadcast command."""
        with self.drones_lock:
            drones = list(self.active_drones.items())

        if not drones:
            print("No drones to broadcast to.")
            return

        print(f"[MCC] Broadcasting to {len(drones)} drones...")

        # 1. Generate Group Key (GK)
        session_keys = [info["session_key"] for _, info in drones]
        # Sort by drone_id to ensure deterministic GK generation (consistent with user request logic if any)
        # But here we just need *a* key.
        # Let's sort to be safe/consistent.
        drones.sort(key=lambda x: x[0])
        sorted_session_keys = [info["session_key"] for _, info in drones]

        self.group_key = generate_group_key(sorted_session_keys, self.private_key)
        print(f"[MCC] Group Key generated: {self.group_key.hex()[:10]}...")

        # 2. Distribute Group Key (Opcode 70)
        print(f"[MCC] Phase 1: Distributing Group Key...")
        for drone_id, info in drones:
            try:
                packet = create_group_key_packet(self.group_key, info["session_key"])
                info["socket"].sendall(struct.pack("!I", len(packet)))
                info["socket"].sendall(packet)
            except Exception as e:
                print(f"[MCC ERROR] Failed to send GK to {drone_id}: {e}")

        # 3. Send Broadcast Command (Opcode 80)
        print(f"[MCC] Phase 2: Sending Broadcast Command...")
        broadcast_packet = create_broadcast_packet(command, self.group_key)

        for drone_id, info in drones:
            try:
                # We reuse the same packet for all drones since they share the GK
                info["socket"].sendall(struct.pack("!I", len(broadcast_packet)))
                info["socket"].sendall(broadcast_packet)
                print(f"[MCC] Sent command to {drone_id}")
            except Exception as e:
                print(f"[MCC ERROR] Failed to send command to {drone_id}: {e}")

        print(f"[MCC] Broadcast complete.")

    def handle_drone(self, client_socket, address):
        """
        Handle a single drone connection - PHASE 0 ONLY.
        Sends parameter initialization message.
        """
        try:
            print(f"[MCC] [{address}] ===== PHASE 0: Parameter Initialization =====")

            # Create parameter initialization message
            param_msg = create_param_init_message(
                self.p, self.g, self.security_level, self.mcc_id, self.private_key
            )

            print(f"[MCC] [{address}] Sending parameters...")
            print(f"[MCC] [{address}]   - Prime (p): {self.p.bit_length()} bits")
            print(f"[MCC] [{address}]   - Generator (g): {self.g}")
            print(f"[MCC] [{address}]   - Security Level: {self.security_level}")
            print(f"[MCC] [{address}]   - MCC ID: {self.mcc_id}")

            # Send message length first, then message
            msg_len = len(param_msg)
            client_socket.sendall(struct.pack("!I", msg_len))
            client_socket.sendall(param_msg)

            print(f"[MCC] [{address}] ✓ Parameters sent ({msg_len} bytes)")
            print(f"[MCC] [{address}] Waiting for drone to verify...\n")

            # ===== PHASE 1: AUTHENTICATION =====
            print(f"[MCC] [{address}] ===== PHASE 1: Authentication =====")

            # Helper for receiving
            def recv_exact(sock, n):
                data = b""
                while len(data) < n:
                    chunk = sock.recv(n - len(data))
                    if not chunk:
                        return None
                    data += chunk
                return data

            # 1. Receive message length
            msg_len_data = recv_exact(client_socket, 4)
            if not msg_len_data:
                print(f"[MCC ERROR] [{address}] Client disconnected before Phase 1A")
                return

            msg_len = struct.unpack("!I", msg_len_data)[0]
            print(f"[MCC] [{address}] Receiving Phase 1A ({msg_len} bytes)...")

            msg_1a = recv_exact(client_socket, msg_len)
            if not msg_1a:
                print(f"[MCC ERROR] [{address}] Failed to receive body of Phase 1A")
                return

            print(f"[MCC] [{address}] Processing Phase 1A...")
            try:
                # 1. Verify and Decrypt Phase 1A (with replay protection)
                result_1a = verify_and_decrypt_phase_1a(
                    msg_1a,
                    self.private_key,
                    self.p,
                    self.g,
                    self.authorized_keys,
                    mcc_server=self,  # Pass server instance for replay protection
                )

                kd_mcc_int = result_1a["kd_mcc_int"]
                drone_public_key = result_1a["drone_public_key"]

                # 2. Create Phase 1B
                resp_1b, rn_mcc, ts_mcc = create_phase_1b_response(
                    kd_mcc_int,
                    drone_public_key,
                    self.private_key,
                    self.mcc_id,
                    self.p,
                    self.g,
                )

                print(f"[MCC] [{address}] ✓ Phase 1A Verified. Sending Phase 1B...")

                # Send Phase 1B
                resp_len = len(resp_1b)
                client_socket.sendall(struct.pack("!I", resp_len))
                client_socket.sendall(resp_1b)
                print(f"[MCC] [{address}] ✓ Phase 1B Sent ({resp_len} bytes)")

                # Store session data if needed

                # ===== PHASE 2: CONFIRMATION =====
                print(f"[MCC] [{address}] ===== PHASE 2: Confirmation =====")

                # 3. Derive Session Key
                session_key = derive_session_key(
                    kd_mcc_int.to_bytes(32, byteorder="big"),
                    result_1a["ts_i"],
                    ts_mcc,
                    result_1a["rn_i"],
                    rn_mcc,
                )
                print(f"[MCC] [{address}] Session Key Derived.")

                # 4. Wait for Phase 2 Confirmation
                print(f"[MCC] [{address}] Waiting for Phase 2 Confirmation...")

                # Receive length
                msg_len_data = recv_exact(client_socket, 4)
                if not msg_len_data:
                    print(f"[MCC ERROR] [{address}] Client disconnected before Phase 2")
                    return

                msg_len = struct.unpack("!I", msg_len_data)[0]
                msg_2 = recv_exact(client_socket, msg_len)

                if not msg_2:
                    print(f"[MCC ERROR] [{address}] Failed to receive Phase 2 body")
                    return

                # 5. Verify Phase 2
                drone_id = result_1a[
                    "drone_id"
                ]  # Use ID from Phase 1A (verified by signature)

                success, ts_final = verify_phase_2_confirmation(
                    msg_2, session_key, drone_id
                )

                # 6. Create and Send Response
                response_packet = create_phase_2_response(
                    success, drone_id, session_key
                )

                # Send length first
                client_socket.sendall(struct.pack("!I", len(response_packet)))
                client_socket.sendall(response_packet)

                if success:
                    print(
                        f"[MCC] [{address}] ✓ SUCCESS: Drone {drone_id} Authenticated!"
                    )

                    # Add to Registry and Update GK
                    self.add_drone_to_fleet(
                        drone_id, session_key, client_socket, address
                    )

                    # Keep connection alive for commands
                    print(f"[MCC] [{address}] Entering command loop for {drone_id}.")
                    while self.running:
                        try:
                            # Simple heartbeat or command listener could go here
                            # For now, just wait for data (which might indicate disconnect)
                            data = client_socket.recv(1024)
                            if not data:
                                break  # Disconnect
                        except:
                            break

                else:
                    print(
                        f"[MCC] [{address}] ✗ FAILURE: Authentication Rejected for {drone_id}"
                    )
                    return

            except Exception as e:
                print(f"[MCC ERROR] [{address}] Authentication failed: {e}")
                return
            finally:
                # Proper cleanup:
                # We need to access drone_id safely
                # In Python, variables defined in try block are accessible in finally if assigned before exception
                # But if exception happened before drone_id assignment, it won't be defined.
                try:
                    target_drone_id = locals().get("drone_id", None)
                    if target_drone_id:
                        with self.drones_lock:
                            if target_drone_id in self.active_drones:
                                del self.active_drones[target_drone_id]
                                print(
                                    f"[MCC] [{address}] Deregistered {target_drone_id}"
                                )
                except Exception as e:
                    print(f"[MCC ERROR] Cleanup failed: {e}")

                try:
                    client_socket.close()
                except:
                    pass

        except Exception as e:
            print(f"[MCC ERROR] [{address}] Connection error: {e}")

    def shutdown(self):
        """Shutdown the server."""
        print("\n[MCC] Shutting down server...")

        # Broadcast shutdown to all drones
        self.broadcast_shutdown()

        self.running = False

        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass

        print("[MCC] Server shutdown complete")

    def broadcast_shutdown(self):
        """Send Opcode 90 to all drones."""
        with self.drones_lock:
            drones = list(self.active_drones.items())

        if not drones:
            return

        print(f"[MCC] Sending shutdown signal to {len(drones)} drones...")
        for drone_id, info in drones:
            try:
                packet = create_shutdown_packet(info["session_key"])
                info["socket"].sendall(struct.pack("!I", len(packet)))
                info["socket"].sendall(packet)
            except Exception as e:
                print(f"[MCC ERROR] Failed to send shutdown to {drone_id}: {e}")


# ==============================================================================
# MAIN
# ==============================================================================


def main():
    print("\n" + "=" * 70)
    print(" Mission Control Center (MCC) - Phase 0: Parameter Initialization")
    print("=" * 70 + "\n")

    # Create MCC server
    # It will auto-load or generate keys in __init__
    mcc = MCCServer(host="127.0.0.1", port=5000, security_level=512)

    # Start server
    mcc.start()


if __name__ == "__main__":
    main()
