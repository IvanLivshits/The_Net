class Capture extends AudioWorkletProcessor {
  constructor(options) {
    super();
    this.size = options.processorOptions.frameSamples;
    this.frame = new Float32Array(this.size);
    this.filled = 0;
  }

  process(inputs) {
    const input = inputs[0] && inputs[0][0];
    if (!input) {
      return true;
    }
    let offset = 0;
    while (offset < input.length) {
      const take = Math.min(this.size - this.filled, input.length - offset);
      this.frame.set(input.subarray(offset, offset + take), this.filled);
      this.filled += take;
      offset += take;
      if (this.filled === this.size) {
        const full = this.frame;
        this.port.postMessage(full, [full.buffer]);
        this.frame = new Float32Array(this.size);
        this.filled = 0;
      }
    }
    return true;
  }
}

class Playback extends AudioWorkletProcessor {
  constructor(options) {
    super();
    this.size = options.processorOptions.frameSamples;
    this.low = options.processorOptions.reserveSamples;
    this.highest = options.processorOptions.reserveLimitSamples;
    this.heldAtAsk = 0;
    this.ranDry = false;
    this.ring = new Float32Array(this.size * 16);
    this.read = 0;
    this.write = 0;
    this.buffered = 0;
    this.asked = false;
    this.sinceAsk = 0;
    this.last = null;
    this.conceals = 0;
    this.port.onmessage = (event) => {
      this.asked = false;
      const message = event.data;
      if (message.pcm && this.ranDry && this.heldAtAsk > 0) {
        this.low = Math.min(this.low + 128, this.highest);
      }
      this.ranDry = false;
      if (message.pcm) {
        this.last = message.pcm;
        this.conceals = 0;
        this.put(message.pcm, 1);
      } else if (message.conceal) {
        if (this.last && this.conceals === 0) {
          this.put(this.last, 0.5);
        } else {
          this.put(new Float32Array(this.size), 0);
        }
        this.conceals += 1;
      }
    };
  }

  put(samples, gain) {
    for (let i = 0; i < samples.length; i += 1) {
      if (this.buffered === this.ring.length) {
        return;
      }
      const fade = gain === 0.5 ? gain * (1 - i / samples.length) : gain;
      this.ring[this.write] = samples[i] * fade;
      this.write = (this.write + 1) % this.ring.length;
      this.buffered += 1;
    }
  }

  process(_inputs, outputs) {
    const out = outputs[0][0];
    for (let i = 0; i < out.length; i += 1) {
      if (this.buffered > 0) {
        out[i] = this.ring[this.read];
        this.read = (this.read + 1) % this.ring.length;
        this.buffered -= 1;
      } else {
        out[i] = 0;
        this.ranDry = this.asked;
      }
    }
    this.sinceAsk += out.length;
    if (this.buffered < this.low && (!this.asked || this.sinceAsk >= this.size)) {
      if (!this.asked) {
        this.heldAtAsk = this.buffered;
      }
      this.asked = true;
      this.sinceAsk = 0;
      this.port.postMessage("need");
    }
    return true;
  }
}

registerProcessor("net-capture", Capture);
registerProcessor("net-playback", Playback);
