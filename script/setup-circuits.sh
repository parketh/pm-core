#!/bin/bash

# Setup trusted setup for all compiled circuits
# Generates .zkey files for each circuit

set -e  # Exit on error

echo "Setting up circuits with trusted setup..."

PTAU_FILE="build/circuits/ppot_0080_14.ptau"

# Check if ptau file exists
if [ ! -f "$PTAU_FILE" ]; then
  echo "Error: Powers of Tau file not found at $PTAU_FILE"
  echo "Please run the download script first"
  exit 1
fi

for r1cs in build/circuits/*Verifier.r1cs; do
  if [ -f "$r1cs" ]; then
    # Extract circuit name without extension
    circuit_name=$(basename "$r1cs" .r1cs)
    zkey_file="build/circuits/${circuit_name}.zkey"

    echo "Setting up $circuit_name..."
    npx snarkjs groth16 setup "$r1cs" "$PTAU_FILE" "$zkey_file"
  fi
done

echo "All circuits setup successfully!"
