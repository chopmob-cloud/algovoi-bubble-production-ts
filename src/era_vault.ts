// SPDX-License-Identifier: Apache-2.0
// Port of era_vault.py (algovoi-bubble-production 0.1.0).
//
// Threshold-custodied era key vault over the r12 epoch store. Root shares
// never seal application data directly: they derive a per-root, per-habitat
// vault key that unlocks random per-era keys held by EpochStore.

import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8 } from "./core/bytes.js";
import * as BL from "./core/bubble_life.js";
import * as EC from "./core/era_custody.js";
import * as ES from "./core/epoch_store.js";

export const VAULT_SUITE = "bubble-production-era-vault-v1";
export const VAULT_PURPOSE = "era-vault";
export const VAULT_WINDOW = 64;

export class EraVaultError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EraVaultError";
  }
}

function vaultKey(shards: unknown, metadata: unknown, habitat: Uint8Array): Uint8Array {
  const digest = sha256(concatBytes(utf8("bubble-production-era-vault|"), habitat));
  try {
    return EC.withCustody(shards, metadata, (custody) =>
      custody.deriveEraKey({
        suite_id: VAULT_SUITE,
        era: 1,
        habitat_digest: digest,
        mlkem_ct_digest: digest,
        purpose: VAULT_PURPOSE,
      }),
    );
  } catch (error) {
    throw new EraVaultError("era vault key derivation failed");
  }
}

export function vaultKeyFromShares(options: {
  shards: unknown;
  metadata: unknown;
  habitat: Uint8Array;
}): Uint8Array {
  return vaultKey(options.shards, options.metadata, options.habitat);
}

function openStore(storePath: string): ES.EpochStore {
  try {
    return new ES.EpochStore(String(storePath), VAULT_WINDOW);
  } catch (error) {
    throw new EraVaultError(
      `era vault store refused: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

function eraKey(store: ES.EpochStore, era: number, key: Uint8Array): Uint8Array {
  try {
    return store.get(era, { vault_key: key });
  } catch (error) {
    if (!(error instanceof ES.StoreError) || error.message !== "unknown era") {
      throw error;
    }
  }
  try {
    return store.create(era, { vault_key: key });
  } catch (error) {
    if (!(error instanceof ES.StoreError)) throw error;
    return store.get(era, { vault_key: key });
  }
}

export function sealWithShares(
  plaintext: unknown,
  options: {
    store_path: string;
    shards: unknown;
    metadata: unknown;
    era: number;
    habitat: Uint8Array;
  },
): Uint8Array {
  if (!(plaintext instanceof Uint8Array)) {
    throw new EraVaultError("plaintext must be bytes");
  }
  const key = vaultKey(options.shards, options.metadata, options.habitat);
  const store = openStore(options.store_path);
  try {
    const eraKeyValue = eraKey(store, options.era, key);
    return BL.seal(eraKeyValue, plaintext, { epoch: options.era, habitat: options.habitat });
  } catch (error) {
    if (error instanceof ES.StoreError || error instanceof BL.LifeError) {
      throw new EraVaultError(`era vault seal failed: ${error.message}`);
    }
    throw error;
  }
}

export function openWithShares(
  blob: unknown,
  options: {
    store_path: string;
    shards: unknown;
    metadata: unknown;
    era: number;
    habitat: Uint8Array;
  },
): Uint8Array {
  const key = vaultKey(options.shards, options.metadata, options.habitat);
  const store = openStore(options.store_path);
  try {
    const eraKeyValue = store.get(options.era, { vault_key: key });
    return BL.open_(eraKeyValue, blob as Uint8Array, {
      epoch: options.era,
      habitat: options.habitat,
    });
  } catch (error) {
    if (error instanceof ES.StoreError || error instanceof BL.LifeError) {
      throw new EraVaultError(`era vault open failed: ${error.message}`);
    }
    throw error;
  }
}

export function destroyEra(options: {
  store_path: string;
  shards: unknown;
  metadata: unknown;
  era: number;
  habitat: Uint8Array;
}): boolean {
  const key = vaultKey(options.shards, options.metadata, options.habitat);
  const store = openStore(options.store_path);
  try {
    return store.destroy(options.era, { vault_key: key });
  } catch (error) {
    if (error instanceof ES.StoreError) {
      throw new EraVaultError(`era vault destroy failed: ${error.message}`);
    }
    throw error;
  }
}
