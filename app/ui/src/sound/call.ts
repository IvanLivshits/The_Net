import type { CallView } from "../bridge";
import type { Sound, SoundSetup, StartSound } from "./engine";

export class CallSound {
  private sound: Sound | null = null;
  private turn = 0;
  private opening = false;
  private muted = false;

  constructor(
    private readonly start: StartSound,
    private readonly setup: () => Promise<SoundSetup>,
    private readonly send: (frame: Uint8Array) => void,
    private readonly failed: () => void,
  ) {}

  get open(): boolean {
    return this.sound !== null || this.opening;
  }

  frame(seq: number, data: Uint8Array): void {
    this.sound?.push(seq, data);
  }

  mute(muted: boolean): void {
    this.muted = muted;
    this.sound?.mute(muted);
  }

  show(view: CallView): void {
    if (view.kind !== "talking") {
      this.close();
      return;
    }
    if (this.open) {
      return;
    }
    const turn = this.turn;
    this.opening = true;
    void this.setup()
      .then((setup) => this.start(setup, this.send))
      .then(
        (sound) => {
          if (turn !== this.turn) {
            sound.stop();
            return;
          }
          this.opening = false;
          this.sound = sound;
          sound.mute(this.muted);
        },
        () => {
          if (turn === this.turn) {
            this.opening = false;
            this.failed();
          }
        },
      );
  }

  private close(): void {
    this.turn += 1;
    this.opening = false;
    this.muted = false;
    this.sound?.stop();
    this.sound = null;
  }
}
