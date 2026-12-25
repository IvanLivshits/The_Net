import { describe, expect, it } from "vitest";
import { JitterBuffer, type Pulled } from "./jitter";

const frame = (seq: number) => new Uint8Array([seq & 0xff]);
const seqOf = (pulled: Pulled) => (pulled.kind === "frame" ? pulled.data[0] : pulled.kind);

function pulls(buffer: JitterBuffer, count: number) {
  return Array.from({ length: count }, () => seqOf(buffer.pull()));
}

describe("the jitter buffer", () => {
  it("gives nothing before it holds as many frames as its target", () => {
    const buffer = new JitterBuffer(2, 6);
    expect(seqOf(buffer.pull())).toBe("wait");
    buffer.push(0, frame(0));
    expect(seqOf(buffer.pull())).toBe("wait");
    buffer.push(1, frame(1));
    expect(pulls(buffer, 2)).toEqual([0, 1]);
  });

  it("puts frames that arrive out of order back in order", () => {
    const buffer = new JitterBuffer(3, 6);
    for (const seq of [1, 0, 2]) {
      buffer.push(seq, frame(seq));
    }
    expect(pulls(buffer, 3)).toEqual([0, 1, 2]);
  });

  it("conceals a lost frame once a later frame is there, and goes on", () => {
    const buffer = new JitterBuffer(2, 6);
    for (const seq of [0, 1, 3, 4]) {
      buffer.push(seq, frame(seq));
    }
    expect(pulls(buffer, 5)).toEqual([0, 1, "conceal", 3, 4]);
    expect(buffer.lost).toBe(1);
  });

  it("drops a frame that arrives after its turn and counts it", () => {
    const buffer = new JitterBuffer(2, 6);
    for (const seq of [0, 1, 3]) {
      buffer.push(seq, frame(seq));
    }
    pulls(buffer, 3);
    expect(buffer.push(2, frame(2))).toBe(false);
    expect(buffer.late).toBe(1);
    expect(seqOf(buffer.pull())).toBe(3);
  });

  it("waits for the next frame when the stream stalls, and plays it when it comes", () => {
    const buffer = new JitterBuffer(1, 6);
    buffer.push(0, frame(0));
    expect(pulls(buffer, 3)).toEqual([0, "conceal", "conceal"]);
    expect(buffer.stalled).toBe(2);
    buffer.push(1, frame(1));
    expect(seqOf(buffer.pull())).toBe(1);
    expect(buffer.late).toBe(0);
  });

  it("takes a frame one time", () => {
    const buffer = new JitterBuffer(1, 6);
    expect(buffer.push(0, frame(0))).toBe(true);
    expect(buffer.push(0, frame(0))).toBe(false);
    expect(buffer.depth).toBe(1);
  });

  it("drops one frame when it stays deeper than its target, so the delay shrinks", () => {
    const buffer = new JitterBuffer(1, 8);
    for (let seq = 0; seq < 3; seq += 1) {
      buffer.push(seq, frame(seq));
    }
    let seq = 3;
    for (let pull = 0; pull < 50; pull += 1) {
      buffer.pull();
      buffer.push(seq, frame(seq));
      seq += 1;
    }
    expect(buffer.skipped).toBe(1);
    expect(buffer.depth).toBe(2);
  });

  it("jumps to the newest frames when it holds more than its limit", () => {
    const buffer = new JitterBuffer(2, 4);
    for (let seq = 0; seq < 10; seq += 1) {
      buffer.push(seq, frame(seq));
    }
    expect(pulls(buffer, 2)).toEqual([8, 9]);
    expect(buffer.skipped).toBe(8);
  });
});
