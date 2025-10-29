## Private Money

Private Money is a protocol for compliant private transfers on-chain. Senders and receivers are visible but transfer amounts and user balances are encrypted. Users can, at any time, reveal balances for compliance or audit purposes using a view key.

This repo contains the core contracts and circuits.

## Setup

1. Install npm dependencies

```bash
yarn
```

2. Install `circom` (note: requires `rust`)

```bash
# refer to latest instructions at: https://docs.circom.io/getting-started/installation/

# clone repo
git clone https://github.com/iden3/circom.git

# install circom
cargo build --release
cargo install --path circom
```

3. Install `snarkjs` (note: requires `node`)

```bash
npm install -g snarkjs
```

4. Download `ptau` file

We use prepared `.ptau` files from the [`privacy-ethereum/perpetualpowersoftau`](https://github.com/privacy-ethereum/perpetualpowersoftau) repo.

The largest circuit `sendVerifier` circuit has 9.7k constraints. We use the `ppot_0080_14.ptau` which has 16.4k points and is 18.1mb in size.

To download the file, run:

```bash
yarn setup
```

1. Build circuits and contracts

```bash
yarn build
```

7. Run tests

```bash
yarn test
```
