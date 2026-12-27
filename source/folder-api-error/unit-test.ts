import { expect, test } from "vitest";
import { FolderApiError } from "@sharadox/end-to-end-encryption-web-library/folder-api-error";

test("carries the status and the server's reason", () => {
  const error = new FolderApiError(403, "forbidden");
  expect(error).toBeInstanceOf(Error);
  expect(error).toMatchObject({
    name: "FolderApiError",
    status: 403,
    reason: "forbidden",
    message: "the folder API refused: 403 forbidden",
  });
});

test("carries the account system's refusal when the server gives one", () => {
  expect(new FolderApiError(403, "forbidden", "closed")).toMatchObject({ reason: "forbidden", refusal: "closed" });
  expect(new FolderApiError(404, "not-found").refusal).toBeUndefined();
});
