#!/bin/bash
# Script to start all servers for the distributed Kerberos system

echo "=========================================="
echo "Starting Distributed Kerberos System"
echo "=========================================="

# Check if keys exist
if [ ! -f "public_keys.json" ]; then
    echo "Generating keys..."
    python3 master_keygen.py
fi

echo ""
echo "Starting AS Nodes..."
python3 as_node.py AS_1 5001 &
AS1_PID=$!
sleep 0.5

python3 as_node.py AS_2 5002 &
AS2_PID=$!
sleep 0.5

python3 as_node.py AS_3 5003 &
AS3_PID=$!
sleep 0.5

echo ""
echo "Starting TGS Nodes..."
python3 tgs_node.py TGS_1 6001 &
TGS1_PID=$!
sleep 0.5

python3 tgs_node.py TGS_2 6002 &
TGS2_PID=$!
sleep 0.5

python3 tgs_node.py TGS_3 6003 &
TGS3_PID=$!
sleep 0.5

echo ""
echo "Starting Service Server..."
python3 service_server.py FILE_SERVICE 7001 &
SERVICE_PID=$!
sleep 1

echo ""
echo "=========================================="
echo "All servers started!"
echo "=========================================="
echo "AS Nodes: ports 5001-5003"
echo "TGS Nodes: ports 6001-6003"
echo "Service Server: port 7001"
echo ""
echo "Press Ctrl+C to stop all servers"
echo "=========================================="

# Function to cleanup on exit
cleanup() {
    echo ""
    echo "Shutting down all servers..."
    kill $AS1_PID $AS2_PID $AS3_PID $TGS1_PID $TGS2_PID $TGS3_PID $SERVICE_PID 2>/dev/null
    echo "All servers stopped."
    exit 0
}

# Trap Ctrl+C
trap cleanup INT

# Wait for all background processes
wait

 
