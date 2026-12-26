/** What a device keeps for one account: its device key and its wrapped account key, for the Access it was made by. */
export type DeviceRecord = { accountId: string; accessId: string; deviceKey: CryptoKey; wrappedKey: string };

/** Where to keep it: the platform's IndexedDB by default. */
export type DeviceStoreOptions = { indexedDB?: IDBFactory };
