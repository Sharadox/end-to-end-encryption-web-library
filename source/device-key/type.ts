/** Which account and which Access (this device's sign-in) a device wrap belongs to. */
export type DevicePlace = { accountId: string; accessId: string };

/** A device wrap: the share goes to the server for this Access, the wrapped key stays on the device. */
export type DeviceWrap = { share: string; wrappedKey: string };
