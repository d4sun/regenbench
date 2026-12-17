#!/bin/bash
# Start the ReGenBench Script Runner
# Usage: ./start.sh
# Then open http://localhost:8501 in your browser

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Starting ReGenBench Script Runner..."
echo ""
echo "This launches a Streamlit web UI at http://localhost:8501"
echo "No backend server needed — all scripts run locally."
echo ""
echo "Press Ctrl+C to stop."
echo ""

cd "$SCRIPT_DIR"
streamlit run app.py --server.port 8501 --server.headless true
