#!/bin/bash
set -euo pipefail

echo "[INFO] Starting CTI STIX Processor..."

if [ ! -d "/data" ]; then
    echo "[ERROR] /data directory not found"
    exit 1
fi

if [ ! -d "/output" ]; then
    echo "[ERROR] /output directory not found"
    exit 1
fi

if [ ! -r "/data/threat_data.json" ]; then
    echo "[ERROR] /data/threat_data.json missing or unreadable"
    exit 1
fi

if [ ! -r "/data/ioc_feed.csv" ]; then
    echo "[ERROR] /data/ioc_feed.csv missing or unreadable"
    exit 1
fi

echo "[INFO] Inputs validated. Running pipeline..."
exit_code=0
python -m src.main "$@" || exit_code=$?

if [ $exit_code -eq 0 ]; then
    echo "[SUCCESS] Processing completed successfully"
else
    echo "[ERROR] Processing failed with exit code $exit_code"
fi

exit $exit_code
