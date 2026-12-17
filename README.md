# @tactveil/solana

TypeScript client for the Tactveil on-chain verifier: the 193-byte authorization message layout, PDAs and instruction builder.

[![CI](https://github.com/tactveil/tactveil-solana/actions/workflows/ci.yml/badge.svg)](https://github.com/tactveil/tactveil-solana/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-a7b2ff)](LICENSE)

Part of [Tactveil](https://tactveil.com). Developed in the [tactveil/tactveil](https://github.com/tactveil/tactveil) monorepo (`packages/solana`); this repository carries that folder's history.

## Install

Not on npm yet. Install from GitHub:

```bash
npm install github:tactveil/tactveil-solana
```

The package ships TypeScript source; Node.js 24.7+ runs it directly, and bundlers compile it.

## Usage

```ts
import { buildVerifyInstructions } from "@tactveil/solana";

// fields and issuer signature come from POST /api/v1/solana/attest
const [ed25519Ix, verifyIx] = buildVerifyInstructions(attestation);
const tx = new Transaction().add(ed25519Ix, verifyIx, yourInstruction);
```

The verifier program is deployed on Solana mainnet with issuer initialization pending: [`8r79y1XKnW82jo5PoG8khtuMKCiq69Cj3qHJsP3p42SV`](https://explorer.solana.com/address/8r79y1XKnW82jo5PoG8khtuMKCiq69Cj3qHJsP3p42SV). Its source is [tactveil/tactveil-program](https://github.com/tactveil/tactveil-program).

Docs: [tactveil.com/docs](https://tactveil.com/docs). Verify our live signing keys: [tactveil.com/verify](https://tactveil.com/verify).

## Development

```bash
npm install
npm run typecheck
npm test
```

## Security

Report vulnerabilities privately: [Security → Report a vulnerability](https://github.com/tactveil/tactveil/security/advisories/new).

## License

[Apache-2.0](LICENSE)
