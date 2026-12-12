import { describe, expect, it } from "vitest";

import { shortKey } from "./person";

describe("the short form of a key", () => {
  it("keeps the prefix, the first four and the last four characters", () => {
    expect(shortKey("tnp_abcdefghijklmnopqrstuvwxyz234567")).toBe("tnp_abcd…4567");
  });

  it("leaves a text that is already short as it is", () => {
    expect(shortKey("tnp_abcd")).toBe("tnp_abcd");
    expect(shortKey("abc")).toBe("abc");
  });

  it("shortens a node key, which has no prefix, in the same way", () => {
    expect(shortKey("bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a")).toBe(
      "bf58…b48a",
    );
  });
});
