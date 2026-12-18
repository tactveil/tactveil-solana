import { Ed25519Program, PublicKey, SystemProgram, SYSVAR_INSTRUCTIONS_PUBKEY, TransactionInstruction } from "@solana/web3.js";

/**
 * Client for the `tactveil_authorization` Anchor program (programs/tactveil-authorization).
 *
 * Authorization message (193 bytes), must match programs/.../src/message.rs exactly:
 *
 *   offset  size  field
 *        0    24  b"tactveil/solana-authz/v1"
 *       24    32  program id
 *       56     1  cluster tag (0 localnet, 1 devnet, 2 mainnet)
 *       57    32  action digest
 *       89    32  authority pubkey (transaction signer)
 *      121    32  recipient pubkey
 *      153    32  nonce (nullifier seed)
 *      185     8  expires_at, i64 little-endian unix seconds
 */
export const MESSAGE_DOMAIN = "tactveil/solana-authz/v1";
export const MESSAGE_LENGTH = 193;

export const CLUSTER_TAG = { localnet: 0, devnet: 1, mainnet: 2 } as const;
export type ClusterTag = (typeof CLUSTER_TAG)[keyof typeof CLUSTER_TAG];

/** sha256("global:verify_and_consume")[0..8]; checked against node:crypto in index.test.ts. */
export const VERIFY_AND_CONSUME_DISCRIMINATOR = Uint8Array.from([0xaa, 0xe4, 0xc6, 0x27, 0x7a, 0x5d, 0x7f, 0xc2]);

export type Bytes32Input = string | Uint8Array;
export type PublicKeyInput = PublicKey | string;

export interface AuthorizationFields {
  programId: PublicKeyInput;
  clusterTag: ClusterTag;
  /** 32 bytes, hex string or bytes */
  actionDigest: Bytes32Input;
  authority: PublicKeyInput;
  recipient: PublicKeyInput;
  /** 32 bytes, hex string or bytes; single use (nullifier PDA seed) */
  nonce: Bytes32Input;
  /** unix seconds */
  expiresAt: number | bigint;
}

export interface VerifyInstructionsInput extends AuthorizationFields {
  /** raw 32-byte Ed25519 issuer public key */
  issuerPublicKey: Uint8Array;
  /** 64-byte Ed25519 signature by the issuer over buildAuthorizationMessage(fields) */
  signature: Uint8Array;
}

function toBytes32(value: Bytes32Input, name: string): Uint8Array {
  if (typeof value === "string") {
    if (!/^[0-9a-fA-F]{64}$/.test(value)) throw new Error(`${name} must be 64 hex characters`);
    return Uint8Array.from(Buffer.from(value, "hex"));
  }
  if (value.length !== 32) throw new Error(`${name} must be 32 bytes`);
  return Uint8Array.from(value);
}

function toPublicKey(value: PublicKeyInput): PublicKey {
  return typeof value === "string" ? new PublicKey(value) : value;
}

function toI64(value: number | bigint): bigint {
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error("expiresAt must be an integer");
  const big = BigInt(value);
  if (big < -(2n ** 63n) || big >= 2n ** 63n) throw new Error("expiresAt out of i64 range");
  return big;
}

function assertClusterTag(tag: number): void {
  if (!Object.values(CLUSTER_TAG).includes(tag as ClusterTag)) throw new Error(`unknown cluster tag ${tag}`);
}

export function buildAuthorizationMessage(fields: AuthorizationFields): Uint8Array {
  assertClusterTag(fields.clusterTag);
  const message = new Uint8Array(MESSAGE_LENGTH);
  const view = new DataView(message.buffer);
  message.set(new TextEncoder().encode(MESSAGE_DOMAIN), 0);
  message.set(toPublicKey(fields.programId).toBytes(), 24);
  message[56] = fields.clusterTag;
  message.set(toBytes32(fields.actionDigest, "actionDigest"), 57);
  message.set(toPublicKey(fields.authority).toBytes(), 89);
  message.set(toPublicKey(fields.recipient).toBytes(), 121);
  message.set(toBytes32(fields.nonce, "nonce"), 153);
  view.setBigInt64(185, toI64(fields.expiresAt), true);
  return message;
}

export function findConfigPda(programId: PublicKeyInput): PublicKey {
  return PublicKey.findProgramAddressSync([Buffer.from("config")], toPublicKey(programId))[0];
}

export function findNullifierPda(programId: PublicKeyInput, nonce: Bytes32Input): PublicKey {
  return PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), toBytes32(nonce, "nonce")],
    toPublicKey(programId),
  )[0];
}

/** Anchor instruction data: discriminator || borsh(VerifyArgs { action_digest, nonce, expires_at }). */
export function encodeVerifyAndConsumeData(actionDigest: Bytes32Input, nonce: Bytes32Input, expiresAt: number | bigint): Buffer {
  const data = Buffer.alloc(8 + 32 + 32 + 8);
  data.set(VERIFY_AND_CONSUME_DISCRIMINATOR, 0);
  data.set(toBytes32(actionDigest, "actionDigest"), 8);
  data.set(toBytes32(nonce, "nonce"), 40);
  data.writeBigInt64LE(toI64(expiresAt), 72);
  return data;
}

/**
 * Returns [ed25519 precompile instruction, verify_and_consume instruction]. They must be placed
 * adjacently and in this order in one transaction: the program reads the instruction at
 * (current index - 1) through the instructions sysvar.
 */
export function buildVerifyInstructions(input: VerifyInstructionsInput): [TransactionInstruction, TransactionInstruction] {
  if (input.issuerPublicKey.length !== 32) throw new Error("issuerPublicKey must be 32 bytes");
  if (input.signature.length !== 64) throw new Error("signature must be 64 bytes");
  const programId = toPublicKey(input.programId);
  const authority = toPublicKey(input.authority);
  const recipient = toPublicKey(input.recipient);

  // web3.js sets all three *_instruction_index fields to u16::MAX (data inside this instruction).
  const ed25519Ix = Ed25519Program.createInstructionWithPublicKey({
    publicKey: input.issuerPublicKey,
    message: buildAuthorizationMessage(input),
    signature: input.signature,
  });

  const verifyIx = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: findConfigPda(programId), isSigner: false, isWritable: false },
      { pubkey: findNullifierPda(programId, input.nonce), isSigner: false, isWritable: true },
      { pubkey: authority, isSigner: true, isWritable: true },
      { pubkey: recipient, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: encodeVerifyAndConsumeData(input.actionDigest, input.nonce, input.expiresAt),
  });

  return [ed25519Ix, verifyIx];
}

/** Wire format returned by TactveilServer.attestSolana(). */
export type SolanaAttestation = Omit<AuthorizationFields, "authority" | "recipient"> & {
  issuerPublicKey: string;
  signature: string;
  message: string;
};

/** Check the intended deployment and accounts before constructing the instruction pair. */
export function buildAttestationInstructions(
  attestation: SolanaAttestation,
  expected: Pick<AuthorizationFields, "programId" | "clusterTag" | "authority" | "recipient">,
): [TransactionInstruction, TransactionInstruction] {
  if (!toPublicKey(expected.programId).equals(toPublicKey(attestation.programId)) || expected.clusterTag !== attestation.clusterTag) {
    throw new Error("attestation program or cluster mismatch");
  }
  const fields = { ...attestation, authority: expected.authority, recipient: expected.recipient };
  if (Buffer.from(buildAuthorizationMessage(fields)).toString("hex") !== attestation.message) {
    throw new Error("attestation message mismatch");
  }
  if (!/^[0-9a-fA-F]{128}$/.test(attestation.signature)) throw new Error("signature must be 128 hex characters");
  return buildVerifyInstructions({
    ...fields,
    issuerPublicKey: toBytes32(attestation.issuerPublicKey, "issuerPublicKey"),
    signature: Buffer.from(attestation.signature, "hex"),
  });
}
