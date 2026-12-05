import { generateKeyPairSync as makeKey, webcrypto } from "node:crypto";

export function inventoryReference() {
  makeKey("rsa", { modulusLength: 2048 });
  return webcrypto.subtle.digest("SHA-512", new Uint8Array());
}
