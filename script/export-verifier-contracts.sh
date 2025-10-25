#!/bin/bash

# Export Solidity verifier contracts for all circuits

set -e  # Exit on error

echo "Exporting Solidity verifier contracts..."
echo ""

# Create output directory if it doesn't exist
mkdir -p src/contracts/verifiers

for zkey in build/circuits/*Verifier.zkey; do
  if [ -f "$zkey" ]; then
    # Extract circuit name without extension
    circuit_name=$(basename "$zkey" .zkey)

    # Capitalize first letter for contract name (e.g., sendVerifier -> SendVerifier)
    contract_name="$(echo ${circuit_name:0:1} | tr '[:lower:]' '[:upper:]')${circuit_name:1}"

    temp_file="build/circuits/${contract_name}.sol"
    final_file="src/contracts/verifiers/${contract_name}.sol"

    echo "Exporting verifier contract for $circuit_name..."

    # Export the Solidity verifier
    npx snarkjs zkey export solidityverifier "$zkey" "$temp_file"

    # Replace Groth16Verifier with the circuit-specific name
    sed -i '' "s/Groth16Verifier/${contract_name}/g" "$temp_file"

    # Copy to src/contracts/verifiers
    cp "$temp_file" "$final_file"

    echo "✅ Saved to $final_file"
    echo ""
  fi
done

echo "All verifier contracts exported successfully!"
echo "Contracts are located in: src/contracts/verifiers/"
