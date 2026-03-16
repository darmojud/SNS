#!/usr/bin/env python3
"""
Service Server
Verifies that incoming tickets have at least 2 valid Schnorr signatures
from different authorities before granting access.
"""

import json
import socket
import sys
from crypto_utils import verify_multi_signature


class ServiceServer:
    def __init__(self, service_id, port):
        self.service_id = service_id
        self.port = port
        self.host = "localhost"
        self.public_keys = self.load_public_keys()

    def load_public_keys(self):
        """Load all public keys for signature verification."""
        try:
            with open("public_keys.json", "r") as f:
                return json.load(f)
        except FileNotFoundError:
            print("Error: public_keys.json not found.")
            print("Please run master_keygen.py first to generate keys.")
            sys.exit(1)

    def start(self):
        """Start the service server."""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)

        print(f"[{self.service_id}] Service Server started on {self.host}:{self.port}")
        print(f"[{self.service_id}] Waiting for service ticket requests...")

        while True:
            try:
                client_socket, address = server_socket.accept()
                print(f"\n[{self.service_id}] Connection from {address}")
                self.handle_request(client_socket)
            except KeyboardInterrupt:
                print(f"\n[{self.service_id}] Shutting down...")
                break
            except Exception as e:
                print(f"[{self.service_id}] Error: {e}")

        server_socket.close()

    def handle_request(self, client_socket):
        """Handle incoming service access request with ticket verification."""
        try:
            # Receive the service ticket
            data = client_socket.recv(8192)
            if not data:
                return

            request = json.loads(data.decode("utf-8"))

            if request.get("type") == "access_service":
                ticket = request["service_ticket"]

                # Extract ticket metadata
                client_id = ticket["client_id"]
                service_id = ticket["service_id"]
                timestamp = ticket["timestamp"]
                lifetime = ticket["lifetime"]
                session_key = ticket["session_key"]
                signatures = ticket["signatures"]

                print(f"[{self.service_id}] Received ticket from client: {client_id}")
                print(f"[{self.service_id}] Service ID: {service_id}")
                print(f"[{self.service_id}] Timestamp: {timestamp}")
                print(f"[{self.service_id}] Lifetime: {lifetime}s")
                print(f"[{self.service_id}] Number of signatures: {len(signatures)}")

                # Verify the service ID matches
                if service_id != self.service_id:
                    response = {
                        "status": "error",
                        "message": f"Service ID mismatch. Expected {self.service_id}, got {service_id}",
                    }
                    client_socket.send(json.dumps(response).encode("utf-8"))
                    print(f"[{self.service_id}] REJECTED: Service ID mismatch")
                    return

                # Reconstruct the ticket payload for verification
                ticket_payload = json.dumps(
                    {
                        "client_id": client_id,
                        "service_id": service_id,
                        "timestamp": timestamp,
                        "lifetime": lifetime,
                        "session_key": session_key,
                    },
                    sort_keys=True,
                ).encode("utf-8")

                # Convert signatures to the format expected by verify_multi_signature
                sig_list = [
                    (sig["R"], sig["s"], sig["authority_id"]) for sig in signatures
                ]

                # Verify that at least 2 valid signatures exist
                if verify_multi_signature(ticket_payload, sig_list, self.public_keys):
                    response = {
                        "status": "success",
                        "message": f"Access granted to {self.service_id}",
                        "service_data": f"Welcome to {self.service_id}! Your session is active.",
                    }
                    client_socket.send(json.dumps(response).encode("utf-8"))
                    print(f"[{self.service_id}] ✓ ACCESS GRANTED to client {client_id}")
                    print(
                        f"[{self.service_id}] Verified {len(sig_list)} signatures successfully"
                    )
                else:
                    response = {
                        "status": "error",
                        "message": "Ticket verification failed. Need at least 2 valid signatures from different authorities.",
                    }
                    client_socket.send(json.dumps(response).encode("utf-8"))
                    print(
                        f"[{self.service_id}] ✗ ACCESS DENIED: Insufficient valid signatures"
                    )

        except Exception as e:
            error_response = {"status": "error", "message": f"Server error: {str(e)}"}
            client_socket.send(json.dumps(error_response).encode("utf-8"))
            print(f"[{self.service_id}] Error handling request: {e}")
        finally:
            client_socket.close()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python service_server.py <SERVICE_ID> <PORT>")
        print("Example: python service_server.py FILE_SERVICE 7001")
        sys.exit(1)

    service_id = sys.argv[1]
    port = int(sys.argv[2])

    # Start the service server
    server = ServiceServer(service_id, port)
    server.start()
