import { IDBFactory } from "fake-indexeddb";
import { expect, test } from "vitest";
import { createDeviceKey } from "@sharadox/end-to-end-encryption-web-library/device-key";
import {
  deleteDeviceRecord,
  readDeviceRecord,
  writeDeviceRecord,
} from "@sharadox/end-to-end-encryption-web-library/device-store";

test("keeps one device record per account in IndexedDB, the device key still unusable outside", async () => {
  const indexedDB = new IDBFactory();
  const deviceKey = await createDeviceKey();
  expect(await readDeviceRecord("a", { indexedDB })).toBeUndefined();
  await writeDeviceRecord({ accountId: "a", accessId: "x", deviceKey, wrappedKey: "e2e1.k.n.c" }, { indexedDB });
  const record = await readDeviceRecord("a", { indexedDB });
  expect(record).toMatchObject({ accountId: "a", accessId: "x", wrappedKey: "e2e1.k.n.c" });
  expect(record!.deviceKey.extractable).toBe(false);
  await writeDeviceRecord({ accountId: "a", accessId: "y", deviceKey, wrappedKey: "e2e1.k.n.d" }, { indexedDB });
  expect((await readDeviceRecord("a", { indexedDB }))!.accessId).toBe("y");
  await deleteDeviceRecord("a", { indexedDB });
  expect(await readDeviceRecord("a", { indexedDB })).toBeUndefined();
});

test("uses the platform's IndexedDB by default, and says so when there is none", async () => {
  await expect(readDeviceRecord("a")).rejects.toThrow("no IndexedDB here");
  const original = globalThis.indexedDB;
  globalThis.indexedDB = new IDBFactory();
  try {
    expect(await readDeviceRecord("a")).toBeUndefined();
  } finally {
    globalThis.indexedDB = original;
  }
});

test("a failing database rejects", async () => {
  const indexedDB = new IDBFactory();
  const broken = {
    open: (...arguments_: Parameters<IDBFactory["open"]>) => {
      const request = indexedDB.open(...arguments_);
      request.addEventListener("upgradeneeded", () => request.transaction!.abort());
      return request;
    },
  } as unknown as IDBFactory;
  await expect(readDeviceRecord("a", { indexedDB: broken })).rejects.toBeDefined();
});

test("a failing request rejects", async () => {
  const failing = () => {
    const request = { error: new Error("disk full") } as unknown as IDBRequest & { onerror?: () => void };
    queueMicrotask(() => request.onerror!());
    return request;
  };
  const database = { transaction: () => ({ objectStore: () => ({ get: failing }) }), close: () => undefined };
  const indexedDB = {
    open: () => {
      const request = { result: database } as unknown as IDBOpenDBRequest & { onsuccess?: () => void };
      queueMicrotask(() => request.onsuccess!());
      return request;
    },
  } as unknown as IDBFactory;
  await expect(readDeviceRecord("a", { indexedDB })).rejects.toThrow("disk full");
});
