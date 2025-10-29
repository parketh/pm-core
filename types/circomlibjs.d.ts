declare module 'circomlibjs' {
  // Accept common input types used by circomlibjs field ops
  type FieldLike = string | number | bigint | Uint8Array

  interface MimcSponge {
    hash(xL: FieldLike, xR: FieldLike, k: FieldLike): { xL: Uint8Array; xR: Uint8Array }
    multiHash(arr: FieldLike[], key?: FieldLike, numOutputs?: number): Uint8Array
    F: Fp
  }

  export function buildMimcSponge(): Promise<MimcSponge>

  export type Point = [bigint, bigint]

  interface BabyJubJub {
    mulPointEscalar(point: Point, scalar: bigint): Point
    F: Fp
    Base8: Point
  }

  export function buildBabyjub(): Promise<BabyJubJub>
}
