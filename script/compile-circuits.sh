#!/bin/bash

# Compile all circom circuits ending with Verifier.circom
# This excludes library files like hasher.circom

set -e  # Exit on error

echo "Compiling circuits..."

for circuit in circuits/*Verifier.circom; do
  if [ -f "$circuit" ]; then
    echo "Compiling $circuit..."
    circom "$circuit" --r1cs --wasm --sym -o build/circuits
  fi
done

echo "All circuits compiled successfully!"
