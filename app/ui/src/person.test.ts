import { describe, expect, it } from "vitest";

import { shortPerson } from "./person";

describe("the short id of a person", () => {
  it("keeps the prefix, the first four and the last four characters", () => {
    expect(shortPerson("tnp_abcdefghijklmnopqrstuvwxyz234567")).toBe("tnp_abcd…4567");
  });

  it("leaves a text that is already short as it is", () => {
    expect(shortPerson("tnp_abcd")).toBe("tnp_abcd");
    expect(shortPerson("abc")).toBe("abc");
  });

  it("shortens a text without the prefix too", () => {
    expect(shortPerson("abcdefghijkl")).toBe("abcd…ijkl");
  });
});
