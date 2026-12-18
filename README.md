# @tactveil/solana

TypeScript client for the Tactveil on-chain verifier: the 193-byte authorization message layout, PDAs and instruction builder.

[![CI](https://github.com/tactveil/tactveil-solana/actions/workflows/ci.yml/badge.svg)](https://github.com/tactveil/tactveil-solana/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-a7b2ff)](LICENSE)

Part of [Tactveil](https://tactveil.com). Developed in the [tactveil/tactveil](https://github.com/tactveil/tactveil) monorepo (`packages/solana`); this repository carries that folder's history.

## Install

Until the npm release, use Node.js 26 and pnpm 11 to build a JavaScript package with declarations from the monorepo.

```bash
git clone https://github.com/tactveil/tactveil.git
cd tactveil
pnpm install --frozen-lockfile
pnpm --filter @tactveil/solana build
cd packages/solana
pnpm pack
```

In your application, run `npm install /path/to/tactveil-solana-0.1.0.tgz`. The workspace uses TypeScript source directly. The tarball uses compiled JavaScript.

## Usage

```ts
import { buildAttestationInstructions, CLUSTER_TAG } from "@tactveil/solana";
import { Transaction } from "@solana/web3.js";

// Use the data object returned by the server SDK's attestSolana method.
// Load these expected values from your application configuration and approved action.
const [ed25519Ix, verifyIx] = buildAttestationInstructions(attestation, {
  programId, clusterTag: CLUSTER_TAG.localnet, authority, recipient,
});
const tx = new Transaction().add(ed25519Ix, verifyIx, yourInstruction);
```

The helper checks the program, cluster and serialized message, then decodes the hex key and signature. The validator verifies the signature. Keep the instruction pair adjacent and use the intended cluster. For raw bytes, use `buildVerifyInstructions`.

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
