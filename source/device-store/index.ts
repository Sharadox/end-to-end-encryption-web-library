import type { DeviceRecord, DeviceStoreOptions } from "@sharadox/end-to-end-encryption-web-library/device-store/type";

const DATABASE = "end-to-end-encryption-web-library";
const STORE = "device";

const open = (options: DeviceStoreOptions): Promise<IDBDatabase> =>
  new Promise((resolve, reject) => {
    const factory = options.indexedDB ?? globalThis.indexedDB;
    if (!factory) {
      reject(new Error("no IndexedDB here"));
      return;
    }
    const request = factory.open(DATABASE, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE, { keyPath: "accountId" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });

const run = async <Result>(
  options: DeviceStoreOptions,
  mode: IDBTransactionMode,
  act: (store: IDBObjectStore) => IDBRequest,
): Promise<Result> => {
  const database = await open(options);
  try {
    return await new Promise<Result>((resolve, reject) => {
      const request = act(database.transaction(STORE, mode).objectStore(STORE));
      request.onsuccess = () => resolve(request.result as Result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    database.close();
  }
};

/**
 * Keeps this device's record for an account in IndexedDB (the browser's only module of this library; the device key
 * stays non-extractable there).
 *
 * @example
 * await writeDeviceRecord({ accountId, accessId, deviceKey, wrappedKey });
 */
export async function writeDeviceRecord(record: DeviceRecord, options: DeviceStoreOptions = {}): Promise<void> {
  await run(options, "readwrite", (store) => store.put(record));
}

/**
 * This device's record for an account, if it was kept unlocked.
 *
 * @example
 * const record = await readDeviceRecord(accountId);
 */
export async function readDeviceRecord(
  accountId: string,
  options: DeviceStoreOptions = {},
): Promise<DeviceRecord | undefined> {
  return run<DeviceRecord | undefined>(options, "readonly", (store) => store.get(accountId));
}

/**
 * Forgets this device's record for an account (Lock This Device, Sign Out).
 *
 * @example
 * await deleteDeviceRecord(accountId);
 */
export async function deleteDeviceRecord(accountId: string, options: DeviceStoreOptions = {}): Promise<void> {
  await run(options, "readwrite", (store) => store.delete(accountId));
}
