import { groth16, ProofObject } from 'snarkjs'
import { Stringifiable, utils } from 'ffjavascript'
import path from 'path'
import { bigintToHex } from './types.utils'

export const generateProof = async (
  verifierContract: string,
  input: Stringifiable,
): Promise<ProofObject> => {
  const wasmPath = path.resolve(
    __dirname,
    `../build/circuits/${verifierContract}_js/${verifierContract}.wasm`,
  )
  const provingKeyPath = path.resolve(__dirname, `../build/circuits/${verifierContract}.zkey`)
  const proof = await groth16.fullProve(input, wasmPath, provingKeyPath)
  return proof
}

export const toSolidityInput = (proof: ProofObject) => {
  const result = {
    proof: utils.stringifyBigInts({
      pA: proof.proof.pi_a.slice(0, 2).map((x) => bigintToHex(BigInt(x))),
      pB: proof.proof.pi_b.slice(0, 2).map((x) =>
        x
          .slice(0, 2)
          .reverse()
          .map((y) => bigintToHex(BigInt(y))),
      ),
      pC: proof.proof.pi_c.slice(0, 2).map((x) => bigintToHex(BigInt(x))),
    }),
    publicSignals: utils.unstringifyBigInts(proof.publicSignals).map((x) => bigintToHex(x)),
  }
  return result
}
