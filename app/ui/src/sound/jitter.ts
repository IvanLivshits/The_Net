export type Pulled =
  | { kind: "frame"; data: Uint8Array }
  | { kind: "conceal" }
  | { kind: "wait" };

const STEADY_PULLS = 50;

export class JitterBuffer {
  private readonly frames = new Map<number, Uint8Array>();
  private next: number | null = null;
  private started = false;
  private above = 0;
  late = 0;
  lost = 0;
  skipped = 0;
  stalled = 0;

  constructor(
    private readonly target: number,
    private readonly max: number,
  ) {}

  get depth(): number {
    return this.frames.size;
  }

  push(seq: number, data: Uint8Array): boolean {
    if (this.started && this.next !== null && seq < this.next) {
      this.late += 1;
      return false;
    }
    if (this.frames.has(seq)) {
      return false;
    }
    this.frames.set(seq, data);
    if (this.next === null || (!this.started && seq < this.next)) {
      this.next = seq;
    }
    return true;
  }

  pull(): Pulled {
    if (this.next === null) {
      return { kind: "wait" };
    }
    if (!this.started) {
      if (this.frames.size < this.target) {
        return { kind: "wait" };
      }
      this.started = true;
    }
    if (this.frames.size > this.max) {
      this.jump();
    }
    const data = this.frames.get(this.next);
    if (data === undefined) {
      if (this.frames.size === 0) {
        this.stalled += 1;
        this.above = 0;
        return { kind: "conceal" };
      }
      this.lost += 1;
      this.next += 1;
      return { kind: "conceal" };
    }
    this.frames.delete(this.next);
    this.next += 1;
    this.above = this.frames.size > this.target ? this.above + 1 : 0;
    if (this.above >= STEADY_PULLS) {
      this.above = 0;
      this.skip();
    }
    return { kind: "frame", data };
  }

  private skip(): void {
    if (this.next === null) {
      return;
    }
    if (this.frames.delete(this.next)) {
      this.skipped += 1;
    }
    this.next += 1;
  }

  private jump(): void {
    const newest = Math.max(...this.frames.keys());
    const from = newest - this.target + 1;
    for (const seq of [...this.frames.keys()]) {
      if (seq < from) {
        this.frames.delete(seq);
        this.skipped += 1;
      }
    }
    this.next = from;
  }
}
