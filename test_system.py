#!/usr/bin/env python3
"""
Test script for the distributed Kerberos system.
Tests the complete protocol flow with proper verification.
"""

import subprocess
import time
import sys
import os
import signal


def start_server(command, name):
    """Start a server process."""
    process = subprocess.Popen(
        command,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        preexec_fn=os.setsid,
    )
    print(f"✓ Started {name} (PID: {process.pid})")
    return process


def stop_servers(processes):
    """Stop all server processes."""
    print("\nStopping all servers...")
    for name, process in processes.items():
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            print(f"✓ Stopped {name}")
        except:
            pass


def run_test():
    """Run the complete system test."""
    processes = {}

    try:
        print("=" * 60)
        print("DISTRIBUTED KERBEROS SYSTEM TEST")
        print("=" * 60)

        # Check if keys exist
        if not os.path.exists("public_keys.json"):
            print("\nGenerating keys...")
            subprocess.run(["python3", "master_keygen.py"], check=True)
            print("✓ Keys generated")

        print("\n1. Starting AS Nodes...")
        processes["AS_1"] = start_server("python3 as_node.py AS_1 5001", "AS_1")
        time.sleep(0.5)
        processes["AS_2"] = start_server("python3 as_node.py AS_2 5002", "AS_2")
        time.sleep(0.5)
        processes["AS_3"] = start_server("python3 as_node.py AS_3 5003", "AS_3")
        time.sleep(0.5)

        print("\n2. Starting TGS Nodes...")
        processes["TGS_1"] = start_server("python3 tgs_node.py TGS_1 6001", "TGS_1")
        time.sleep(0.5)
        processes["TGS_2"] = start_server("python3 tgs_node.py TGS_2 6002", "TGS_2")
        time.sleep(0.5)
        processes["TGS_3"] = start_server("python3 tgs_node.py TGS_3 6003", "TGS_3")
        time.sleep(0.5)

        print("\n3. Starting Service Server...")
        processes["SERVICE"] = start_server(
            "python3 service_server.py FILE_SERVICE 7001", "FILE_SERVICE"
        )
        time.sleep(1)

        print("\n" + "=" * 60)
        print("All servers started successfully!")
        print("=" * 60)

        # Wait a bit for servers to be ready
        print("\nWaiting for servers to initialize...")
        time.sleep(2)

        print("\n" + "=" * 60)
        print("4. Running Client Test")
        print("=" * 60)

        # Run the client
        result = subprocess.run(
            ["python3", "client.py", "alice", "FILE_SERVICE", "localhost", "7001"],
            capture_output=True,
            text=True,
        )

        print(result.stdout)

        if (
            result.returncode == 0
            and "PROTOCOL COMPLETED SUCCESSFULLY" in result.stdout
        ):
            print("\n" + "=" * 60)
            print("✓ TEST PASSED: Protocol completed successfully!")
            print("=" * 60)
            success = True
        else:
            print("\n" + "=" * 60)
            print("✗ TEST FAILED")
            print("=" * 60)
            if result.stderr:
                print("Error output:")
                print(result.stderr)
            success = False

        # Keep servers running for a moment
        time.sleep(1)

        return success

    except KeyboardInterrupt:
        print("\n\nTest interrupted by user")
        return False
    except Exception as e:
        print(f"\n✗ Test failed with error: {e}")
        import traceback

        traceback.print_exc()
        return False
    finally:
        stop_servers(processes)


if __name__ == "__main__":
    print("\nThis test will:")
    print("1. Start all AS nodes (3 servers)")
    print("2. Start all TGS nodes (3 servers)")
    print("3. Start the service server")
    print("4. Run a client to test the complete protocol")
    print("5. Verify that access is granted with valid signatures")
    print("\nPress Ctrl+C to cancel, or wait 3 seconds to continue...")

    try:
        time.sleep(3)
    except KeyboardInterrupt:
        print("\nTest cancelled")
        sys.exit(0)

    success = run_test()

    if success:
        print("\n✓ All tests passed!")
        sys.exit(0)
    else:
        print("\n✗ Tests failed!")
        sys.exit(1)
