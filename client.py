#!/usr/bin/env python3
"""
Client Implementation
Orchestrates the distributed Kerberos-like protocol:
1. Request TGT from AS cluster (collect at least 2 signatures)
2. Use TGT to request Service Ticket from TGS cluster (collect at least 2 signatures)
3. Present Service Ticket to Service Server for access
"""

import json
import socket
import time
import os
import sys


class KerberosClient:
    def __init__(self, client_id):
        self.client_id = client_id
        self.public_keys = self.load_public_keys()

        # Default AS and TGS node configurations
        self.as_nodes = [
            ("AS_1", "localhost", 5001),
            ("AS_2", "localhost", 5002),
            ("AS_3", "localhost", 5003),
        ]

        self.tgs_nodes = [
            ("TGS_1", "localhost", 6001),
            ("TGS_2", "localhost", 6002),
            ("TGS_3", "localhost", 6003),
        ]

    def load_public_keys(self):
        """Load public keys for verification."""
        try:
            with open("public_keys.json", "r") as f:
                return json.load(f)
        except FileNotFoundError:
            print("Error: public_keys.json not found.")
            print("Please run master_keygen.py first to generate keys.")
            sys.exit(1)

    def request_signature(self, host, port, request_data):
        """Send a signing request to an authority node and get the signature."""
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.settimeout(5)
            client_socket.connect((host, port))

            # Send request
            client_socket.send(json.dumps(request_data).encode("utf-8"))

            # Receive response
            response_data = client_socket.recv(4096)
            response = json.loads(response_data.decode("utf-8"))

            client_socket.close()

            if response["status"] == "success":
                return {
                    "authority_id": response["authority_id"],
                    "R": response["R"],
                    "s": response["s"],
                }
            else:
                print(
                    f"Error from authority: {response.get('message', 'Unknown error')}"
                )
                return None

        except Exception as e:
            print(f"Failed to connect to {host}:{port} - {e}")
            return None

    def request_tgt(self):
        """
        Phase 1: Request TGT from AS cluster.
        Collect at least 2 valid signatures from different AS nodes.
        """
        print("\n" + "=" * 60)
        print("PHASE 1: Requesting TGT from AS Cluster")
        print("=" * 60)

        # Generate session key for TGT
        tgs_session_key = os.urandom(32).hex()

        # Create TGT payload
        timestamp = int(time.time())
        lifetime = 3600  # 1 hour

        tgt_payload = {
            "client_id": self.client_id,
            "service_id": "TGS",
            "timestamp": timestamp,
            "lifetime": lifetime,
            "session_key": tgs_session_key,
        }

        # Serialize payload for signing
        payload_str = json.dumps(tgt_payload, sort_keys=True)

        print(f"Client ID: {self.client_id}")
        print(f"Requesting TGT with timestamp: {timestamp}")
        print(f"TGT Lifetime: {lifetime}s")

        # Collect signatures from AS nodes
        signatures = []
        for node_id, host, port in self.as_nodes:
            print(f"\nContacting {node_id} at {host}:{port}...")

            request = {"type": "sign_tgt", "ticket_payload": payload_str}

            signature = self.request_signature(host, port, request)
            if signature:
                signatures.append(signature)
                print(f"✓ Received signature from {node_id}")
            else:
                print(f"✗ Failed to get signature from {node_id}")

        if len(signatures) < 2:
            print(
                f"\n✗ FAILED: Only collected {len(signatures)} signature(s). Need at least 2."
            )
            return None

        print(f"\n✓ SUCCESS: Collected {len(signatures)} signatures from AS cluster")

        # Construct TGT
        tgt = {
            "client_id": self.client_id,
            "service_id": "TGS",
            "timestamp": timestamp,
            "lifetime": lifetime,
            "session_key": tgs_session_key,
            "signatures": signatures,
        }

        return tgt

    def request_service_ticket(self, tgt, service_id):
        """
        Phase 2: Request Service Ticket from TGS cluster using TGT.
        Collect at least 2 valid signatures from different TGS nodes.
        """
        print("\n" + "=" * 60)
        print("PHASE 2: Requesting Service Ticket from TGS Cluster")
        print("=" * 60)

        # Generate session key for Service Ticket
        service_session_key = os.urandom(32).hex()

        # Create Service Ticket payload
        timestamp = int(time.time())
        lifetime = 3600  # 1 hour

        service_ticket_payload = {
            "client_id": self.client_id,
            "service_id": service_id,
            "timestamp": timestamp,
            "lifetime": lifetime,
            "session_key": service_session_key,
        }

        # Serialize payload for signing
        payload_str = json.dumps(service_ticket_payload, sort_keys=True)

        print(f"Client ID: {self.client_id}")
        print(f"Target Service: {service_id}")
        print(f"Service Ticket timestamp: {timestamp}")
        print(f"Service Ticket Lifetime: {lifetime}s")

        # Collect signatures from TGS nodes
        signatures = []
        for node_id, host, port in self.tgs_nodes:
            print(f"\nContacting {node_id} at {host}:{port}...")

            request = {
                "type": "sign_service_ticket",
                "ticket_payload": payload_str,
                "tgt": tgt,  # Include TGT for authentication (in real system, would verify this)
            }

            signature = self.request_signature(host, port, request)
            if signature:
                signatures.append(signature)
                print(f"✓ Received signature from {node_id}")
            else:
                print(f"✗ Failed to get signature from {node_id}")

        if len(signatures) < 2:
            print(
                f"\n✗ FAILED: Only collected {len(signatures)} signature(s). Need at least 2."
            )
            return None

        print(f"\n✓ SUCCESS: Collected {len(signatures)} signatures from TGS cluster")

        # Construct Service Ticket
        service_ticket = {
            "client_id": self.client_id,
            "service_id": service_id,
            "timestamp": timestamp,
            "lifetime": lifetime,
            "session_key": service_session_key,
            "signatures": signatures,
        }

        return service_ticket

    def access_service(self, service_ticket, service_host, service_port):
        """
        Phase 3: Present Service Ticket to Service Server for access.
        """
        print("\n" + "=" * 60)
        print("PHASE 3: Accessing Service Server")
        print("=" * 60)

        print(f"Connecting to service at {service_host}:{service_port}...")

        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.settimeout(10)
            client_socket.connect((service_host, service_port))

            # Send service access request with ticket
            request = {"type": "access_service", "service_ticket": service_ticket}

            client_socket.send(json.dumps(request).encode("utf-8"))

            # Receive response
            response_data = client_socket.recv(8192)
            response = json.loads(response_data.decode("utf-8"))

            client_socket.close()

            if response["status"] == "success":
                print(f"\n✓ ACCESS GRANTED!")
                print(f"Message: {response['message']}")
                print(f"Service Data: {response.get('service_data', 'N/A')}")
                return True
            else:
                print(f"\n✗ ACCESS DENIED!")
                print(f"Reason: {response.get('message', 'Unknown error')}")
                return False

        except Exception as e:
            print(f"\n✗ Failed to access service: {e}")
            return False


def main():
    if len(sys.argv) < 2:
        print(
            "Usage: python client.py <CLIENT_ID> [SERVICE_ID] [SERVICE_HOST] [SERVICE_PORT]"
        )
        print("Example: python client.py alice FILE_SERVICE localhost 7001")
        sys.exit(1)

    client_id = sys.argv[1]
    service_id = sys.argv[2] if len(sys.argv) > 2 else "FILE_SERVICE"
    service_host = sys.argv[3] if len(sys.argv) > 3 else "localhost"
    service_port = int(sys.argv[4]) if len(sys.argv) > 4 else 7001

    print("=" * 60)
    print("DISTRIBUTED KERBEROS-LIKE AUTHENTICATION PROTOCOL")
    print("=" * 60)
    print(f"Client ID: {client_id}")
    print(f"Target Service: {service_id}")
    print(f"Service Location: {service_host}:{service_port}")

    # Initialize client
    client = KerberosClient(client_id)

    # Step 1: Get TGT from AS cluster
    tgt = client.request_tgt()
    if not tgt:
        print("\n✗ Failed to obtain TGT. Exiting.")
        sys.exit(1)

    # Step 2: Get Service Ticket from TGS cluster
    service_ticket = client.request_service_ticket(tgt, service_id)
    if not service_ticket:
        print("\n✗ Failed to obtain Service Ticket. Exiting.")
        sys.exit(1)

    # Step 3: Access the service
    success = client.access_service(service_ticket, service_host, service_port)

    print("\n" + "=" * 60)
    if success:
        print("PROTOCOL COMPLETED SUCCESSFULLY")
    else:
        print("PROTOCOL FAILED")
    print("=" * 60)


if __name__ == "__main__":
    main()
