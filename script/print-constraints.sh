#!/bin/bash

# Print constraint information for all compiled circuits

set -e  # Exit on error

echo "=== Circuit Constraints ==="
echo ""

for circuit in circuits/*Verifier.circom; do
  if [ -f "$circuit" ]; then
    # Extract just the filename without path or extension
    circuit_name=$(basename "$circuit" .circom)
    r1cs_file="build/circuits/${circuit_name}.r1cs"

    if [ -f "$r1cs_file" ]; then
      echo "=� Circuit: $circuit_name"
      echo "-----------------------------------"
      npx snarkjs r1cs info "$r1cs_file"
      echo ""
    else
      echo "Warning: $r1cs_file not found (skipping)"
      echo ""
    fi
  fi
done

echo "=== Done ==="
