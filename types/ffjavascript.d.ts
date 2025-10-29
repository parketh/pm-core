declare module 'ffjavascript' {
  type Stringifiable =
    | bigint
    | Uint8Array
    | string
    | number
    | { [key: string]: Stringifiable }
    | Stringifiable[]

  type Unstringifiable = string | bigint | { [key: string]: Unstringifiable } | Unstringifiable[]

  export const utils: {
    stringifyBigInts: (o: Stringifiable) => string[]
    unstringifyBigInts: (o: Unstringifiable) => bigint[]
  }
}
