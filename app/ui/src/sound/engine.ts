import { JitterBuffer } from "./jitter";

export type SoundSetup = { frameMs: number; bufferFrames: number };

export const DEFAULT_SETUP: SoundSetup = { frameMs: 20, bufferFrames: 2 };

export interface Sound {
  push(seq: number, data: Uint8Array): void;
  mute(muted: boolean): void;
  stop(): void;
}

export type StartSound = (setup: SoundSetup, send: (frame: Uint8Array) => void) => Promise<Sound>;

const RATE = 48000;
const BITRATE = 24000;
const RESERVE_MS = 6;
const RESERVE_LIMIT_MS = 24;
const MAX_DEPTH_MS = 120;

export const startSound: StartSound = async (setup, send) => {
  const frameSamples = (RATE * setup.frameMs) / 1000;
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
  });
  const context = new AudioContext({ sampleRate: RATE, latencyHint: "interactive" });
  let stopped = false;
  const closeAll = () => {
    stopped = true;
    for (const track of stream.getTracks()) {
      track.stop();
    }
    void context.close();
  };
  try {
    await context.audioWorklet.addModule("/sound-worklets.js");
    await context.resume();
  } catch (error) {
    closeAll();
    throw error;
  }

  const jitter = new JitterBuffer(
    setup.bufferFrames,
    Math.max(setup.bufferFrames + 2, Math.ceil(MAX_DEPTH_MS / setup.frameMs)),
  );
  const playback = new AudioWorkletNode(context, "net-playback", {
    numberOfInputs: 0,
    numberOfOutputs: 1,
    outputChannelCount: [1],
    processorOptions: {
      frameSamples,
      reserveSamples: (RATE * RESERVE_MS) / 1000,
      reserveLimitSamples: (RATE * RESERVE_LIMIT_MS) / 1000,
    },
  });
  playback.connect(context.destination);

  const decoder = new AudioDecoder({
    output: (audio) => {
      const pcm = new Float32Array(audio.numberOfFrames);
      audio.copyTo(pcm, { planeIndex: 0, format: "f32-planar" });
      audio.close();
      if (!stopped) {
        playback.port.postMessage({ pcm }, [pcm.buffer]);
      }
    },
    error: () => undefined,
  });
  decoder.configure({ codec: "opus", sampleRate: RATE, numberOfChannels: 1 });
  let played = 0;
  playback.port.onmessage = () => {
    if (stopped) {
      return;
    }
    const pulled = jitter.pull();
    if (pulled.kind === "frame") {
      const timestamp = played * setup.frameMs * 1000;
      played += 1;
      decoder.decode(new EncodedAudioChunk({ type: "key", timestamp, data: pulled.data }));
    } else {
      playback.port.postMessage(pulled.kind === "conceal" ? { conceal: true } : { wait: true });
    }
  };

  const encoder = new AudioEncoder({
    output: (chunk) => {
      const bytes = new Uint8Array(chunk.byteLength);
      chunk.copyTo(bytes);
      if (!stopped) {
        send(bytes);
      }
    },
    error: () => undefined,
  });
  encoder.configure({
    codec: "opus",
    sampleRate: RATE,
    numberOfChannels: 1,
    bitrate: BITRATE,
    bitrateMode: "constant",
    opus: { frameDuration: setup.frameMs * 1000, format: "opus" },
  });
  let muted = false;
  let captured = 0;
  const capture = new AudioWorkletNode(context, "net-capture", {
    numberOfInputs: 1,
    numberOfOutputs: 0,
    processorOptions: { frameSamples },
  });
  capture.port.onmessage = (event: MessageEvent<Float32Array<ArrayBuffer>>) => {
    if (stopped) {
      return;
    }
    const samples: Float32Array<ArrayBuffer> = muted ? new Float32Array(frameSamples) : event.data;
    const audio = new AudioData({
      format: "f32-planar",
      sampleRate: RATE,
      numberOfFrames: frameSamples,
      numberOfChannels: 1,
      timestamp: captured * setup.frameMs * 1000,
      data: samples,
    });
    captured += 1;
    encoder.encode(audio);
    audio.close();
  };
  context.createMediaStreamSource(stream).connect(capture);

  return {
    push: (seq, data) => {
      if (!stopped) {
        jitter.push(seq, data);
      }
    },
    mute: (next) => {
      muted = next;
    },
    stop: () => {
      if (stopped) {
        return;
      }
      closeAll();
      capture.disconnect();
      playback.disconnect();
      if (encoder.state !== "closed") {
        encoder.close();
      }
      if (decoder.state !== "closed") {
        decoder.close();
      }
    },
  };
};
