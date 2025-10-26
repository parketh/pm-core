declare module 'snarkjs' {
  export type ProofObject = {
    proof: Proof
    publicSignals: string[]
  }

  export type Proof = {
    pi_a: string[]
    pi_b: string[][]
    pi_c: string[]
    protocol: string
    curve: string
  }

  export const groth16: {
    fullProve: (
      input: Stringifiable,
      wasmFile: string,
      zkeyFileName: string,
    ) => Promise<ProofObject>
    verify: (_vk_verifier: JsonObject, _publicSignals: string[], _proof: Proof) => Promise<boolean>
  }
}
