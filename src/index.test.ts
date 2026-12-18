import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { Ed25519Program, Keypair, PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY, SystemProgram } from "@solana/web3.js";
import { describe, expect, it } from "vitest";
import {
  CLUSTER_TAG,
  MESSAGE_LENGTH,
  VERIFY_AND_CONSUME_DISCRIMINATOR,
  buildAttestationInstructions,
  buildAuthorizationMessage,
  buildVerifyInstructions,
  encodeVerifyAndConsumeData,
  findConfigPda,
  findNullifierPda,
} from "./index.ts";

const programId = new PublicKey("XMi8P67QJxF2PQBs7Xy9y9cgr3AbjmAUhALTmHrb6ra");
const authority = Keypair.generate().publicKey;
const recipient = Keypair.generate().publicKey;
const actionDigest = "ab".repeat(32);
const nonce = new Uint8Array(32).fill(7);
const expiresAt = 1_900_000_000;
const fields = { programId, clusterTag: CLUSTER_TAG.devnet, actionDigest, authority, recipient, nonce, expiresAt };

function issuerKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return { publicKey, privateKey, raw: Uint8Array.from(Buffer.from(jwk.x ?? "", "base64url")) };
}

describe("buildAuthorizationMessage", () => {
  it("produces the documented 193-byte layout", () => {
    const msg = buildAuthorizationMessage(fields);
    expect(msg.length).toBe(MESSAGE_LENGTH);
    expect(Buffer.from(msg.subarray(0, 24)).toString()).toBe("tactveil/solana-authz/v1");
    expect(msg.subarray(24, 56)).toEqual(programId.toBytes());
    expect(msg[56]).toBe(1);
    expect(Buffer.from(msg.subarray(57, 89)).toString("hex")).toBe(actionDigest);
    expect(msg.subarray(89, 121)).toEqual(authority.toBytes());
    expect(msg.subarray(121, 153)).toEqual(recipient.toBytes());
    expect(msg.subarray(153, 185)).toEqual(nonce);
    expect(Buffer.from(msg).readBigInt64LE(185)).toBe(BigInt(expiresAt));
  });

  it("rejects malformed inputs", () => {
    expect(() => buildAuthorizationMessage({ ...fields, actionDigest: "abc" })).toThrow(/64 hex/);
    expect(() => buildAuthorizationMessage({ ...fields, nonce: new Uint8Array(31) })).toThrow(/32 bytes/);
    expect(() => buildAuthorizationMessage({ ...fields, expiresAt: 1.5 })).toThrow(/integer/);
    expect(() => buildAuthorizationMessage({ ...fields, clusterTag: 9 as 0 })).toThrow(/cluster tag/);
  });
});

describe("instruction encoding", () => {
  it("discriminator is sha256('global:verify_and_consume')[0..8]", () => {
    const expected = createHash("sha256").update("global:verify_and_consume").digest().subarray(0, 8);
    expect(Buffer.from(VERIFY_AND_CONSUME_DISCRIMINATOR)).toEqual(expected);
  });

  it("encodes borsh VerifyArgs after the discriminator", () => {
    const data = encodeVerifyAndConsumeData(actionDigest, nonce, -1n);
    expect(data.length).toBe(80);
    expect(data.subarray(8, 40).toString("hex")).toBe(actionDigest);
    expect(data.subarray(40, 72)).toEqual(Buffer.from(nonce));
    expect(data.readBigInt64LE(72)).toBe(-1n);
  });

  it("derives PDAs deterministically and per nonce", () => {
    expect(findConfigPda(programId).equals(findConfigPda(programId.toBase58()))).toBe(true);
    expect(findNullifierPda(programId, nonce).equals(findNullifierPda(programId, nonce))).toBe(true);
    expect(findNullifierPda(programId, nonce).equals(findNullifierPda(programId, new Uint8Array(32)))).toBe(false);
  });
});

describe("buildVerifyInstructions", () => {
  it("binds a node:crypto Ed25519 signature into an ed25519 precompile instruction the program accepts", () => {
    const issuer = issuerKeys();
    const message = buildAuthorizationMessage(fields);
    const signature = Uint8Array.from(sign(null, message, issuer.privateKey));
    expect(verify(null, message, issuer.publicKey, signature)).toBe(true);

    const [edIx, verifyIx] = buildVerifyInstructions({ ...fields, issuerPublicKey: issuer.raw, signature });

    // Mirror of the on-chain parser (ed25519.rs): one signature, all data inside this instruction.
    expect(edIx.programId.equals(Ed25519Program.programId)).toBe(true);
    const d = edIx.data;
    expect(d[0]).toBe(1);
    const [sigOff, sigIx, pkOff, pkIx, msgOff, msgSize, msgIx] = [0, 1, 2, 3, 4, 5, 6].map((i) => d.readUInt16LE(2 + i * 2));
    expect([sigIx, pkIx, msgIx]).toEqual([0xffff, 0xffff, 0xffff]);
    expect(msgSize).toBe(MESSAGE_LENGTH);
    expect(d.subarray(pkOff, pkOff + 32)).toEqual(Buffer.from(issuer.raw));
    expect(d.subarray(msgOff, msgOff + msgSize)).toEqual(Buffer.from(message));
    const embeddedSig = d.subarray(sigOff, sigOff + 64);
    expect(verify(null, d.subarray(msgOff, msgOff + msgSize), issuer.publicKey, embeddedSig)).toBe(true);

    expect(verifyIx.programId.equals(programId)).toBe(true);
    expect(verifyIx.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable])).toEqual([
      [findConfigPda(programId).toBase58(), false, false],
      [findNullifierPda(programId, nonce).toBase58(), false, true],
      [authority.toBase58(), true, true],
      [recipient.toBase58(), false, false],
      [SYSVAR_INSTRUCTIONS_PUBKEY.toBase58(), false, false],
      [SystemProgram.programId.toBase58(), false, false],
    ]);
    expect(verifyIx.data).toEqual(encodeVerifyAndConsumeData(actionDigest, nonce, expiresAt));
  });

  it("rejects wrong-length keys and signatures", () => {
    const issuer = issuerKeys();
    expect(() => buildVerifyInstructions({ ...fields, issuerPublicKey: issuer.raw, signature: new Uint8Array(63) })).toThrow(/64 bytes/);
    expect(() => buildVerifyInstructions({ ...fields, issuerPublicKey: new Uint8Array(33), signature: new Uint8Array(64) })).toThrow(/32 bytes/);
  });
});

it("converts the API hex response and rejects inconsistent destinations and encoding", () => {
  const message = Buffer.from(buildAuthorizationMessage(fields));
  const issuer = issuerKeys();
  const signature = sign(null, message, issuer.privateKey);
  const att = {
    programId: programId.toBase58(), clusterTag: fields.clusterTag, expiresAt, actionDigest,
    nonce: Buffer.from(nonce).toString("hex"), message: message.toString("hex"),
    issuerPublicKey: Buffer.from(issuer.raw).toString("hex"), signature: signature.toString("hex"),
  };
  expect(buildAttestationInstructions(att, fields)).toEqual(buildVerifyInstructions({ ...fields, issuerPublicKey: issuer.raw, signature }));
  expect(() => buildAttestationInstructions(att, { ...fields, recipient: authority })).toThrow(/message mismatch/);
  expect(() => buildAttestationInstructions(att, { ...fields, clusterTag: CLUSTER_TAG.mainnet })).toThrow(/cluster mismatch/);
  expect(() => buildAttestationInstructions({ ...att, signature: att.signature + "zz" }, fields)).toThrow(/128 hex/);
});
