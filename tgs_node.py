#!/usr/bin/env python3
"""
Ticket Granting Server (TGS) Node
Each TGS node runs independently on a different port and signs Service Ticket requests.
"""

import json
import socket
import sys
from crypto_utils import schnorr_sign


class TGSNode:
    def __init__(self, node_id, port, private_key):
        self.node_id = node_id
        self.port = port
        self.private_key = private_key
        self.host = "localhost"

    def start(self):
        """Start the TGS node server."""
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)

        print(f"[{self.node_id}] TGS Node started on {self.host}:{self.port}")

        while True:
            try:
                client_socket, address = server_socket.accept()
                print(f"[{self.node_id}] Connection from {address}")
                self.handle_request(client_socket)
            except KeyboardInterrupt:
                print(f"\n[{self.node_id}] Shutting down...")
                break
            except Exception as e:
                print(f"[{self.node_id}] Error: {e}")

        server_socket.close()

    def handle_request(self, client_socket):
        """Handle incoming Service Ticket signing request."""
        try:
            # Receive the ticket payload
            data = client_socket.recv(4096)
            if not data:
                return

            request = json.loads(data.decode("utf-8"))

            if request.get("type") == "sign_service_ticket":
                # Extract the ticket payload
                ticket_payload = request["ticket_payload"].encode("utf-8")

                # Sign the payload
                R, s = schnorr_sign(ticket_payload, self.private_key, self.node_id)

                # Send back the signature
                response = {
                    "status": "success",
                    "authority_id": self.node_id,
                    "R": R,
                    "s": s,
                }

                client_socket.send(json.dumps(response).encode("utf-8"))
                print(f"[{self.node_id}] Signed Service Ticket request")

        except Exception as e:
            error_response = {"status": "error", "message": str(e)}
            client_socket.send(json.dumps(error_response).encode("utf-8"))
            print(f"[{self.node_id}] Error handling request: {e}")
        finally:
            client_socket.close()


def load_private_key(node_id):
    """Load the private key for this node."""
    filename = f"{node_id.lower()}_private.json"
    try:
        with open(filename, "r") as f:
            data = json.load(f)
            return data["private_key"]
    except FileNotFoundError:
        print(f"Error: Private key file '{filename}' not found.")
        print("Please run master_keygen.py first to generate keys.")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python tgs_node.py <NODE_ID> <PORT>")
        print("Example: python tgs_node.py TGS_1 6001")
        sys.exit(1)

    node_id = sys.argv[1]
    port = int(sys.argv[2])

    # Validate node_id
    if node_id not in ["TGS_1", "TGS_2", "TGS_3"]:
        print(f"Error: Invalid node_id '{node_id}'. Must be TGS_1, TGS_2, or TGS_3")
        sys.exit(1)

    # Load private key
    private_key = load_private_key(node_id)

    # Start the TGS node
    node = TGSNode(node_id, port, private_key)
    node.start()
