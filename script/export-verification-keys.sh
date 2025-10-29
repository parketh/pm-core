#!/bin/bash

# Export verification keys for all circuits

set -e  # Exit on error

echo "Exporting verification keys..."
echo ""

for zkey in build/circuits/*Verifier.zkey; do
  if [ -f "$zkey" ]; then
    # Extract circuit name without extension
    circuit_name=$(basename "$zkey" .zkey)
    vkey_file="build/circuits/${circuit_name}_verification_key.json"

    echo "Exporting verification key for $circuit_name..."
    npx snarkjs zkey export verificationkey "$zkey" "$vkey_file"
    echo "Saved to $vkey_file"
    echo ""
  fi
done

echo "All verification keys exported successfully!"
