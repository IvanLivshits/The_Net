# 0013: a call with a friend

## Context

A person adds a friend and wants to talk to them: voice, two people, with the lowest delay that the network gives. The sound goes over the connection between the two devices, and that connection is direct when the network allows it.

This ADR says what the core does, and in one section what the sound path does. The core carries bytes and knows nothing about sound. The codec, the microphone and the playback are in the crate `net-voice`, and the bridge of the app joins it to the core.

Three kinds of statement appear below. "The code" means that the source says it. "The test" means that a test ran it. "Not checked" means that neither is true.

## Decision

### Who may call

- Each friend may call. The level `Guest` gets the ping and the call.
- The call is a service of its own, `0x0C`. Its audience is "friends only": `Audience::Friends` in `access.rs`. An own device and a node without a proof get the reset of an unknown service. A call to an own device is not part of this version.
- A device takes a call only after the app asked for the calls with `node.calls()`. A node of the command line takes none, and the caller learns that no device answered.

### The signals

The signals go over one stream of the connection, which QUIC delivers in order and without loss. The caller opens the stream and sends the byte of the service, then the signals. A signal is one byte, and the hang-up has a second byte for its reason.

| Byte | Signal | Who sends it |
| --- | --- | --- |
| 0x01 | offer | the caller, first |
| 0x02 | ringing | the device that rings |
| 0x03 | accept | the device that rings |
| 0x04 | decline | the device that rings |
| 0x05 | busy | the device, in place of ringing |
| 0x06 | hang-up, then a reason | each side |

The reasons of a hang-up: `0x01` the call ended, `0x02` another device answered, `0x03` no answer, `0x04` too soon after a call that was not taken.

A signal that is not known ends the call as a lost connection. The offer carries no number of the call: a connection carries one call, so there is nothing to tell apart.

### The sound

- A frame of sound goes in one QUIC datagram of the same connection: `0x0C`, the sequence number as 4 bytes with the high byte first, then the bytes of the frame. A frame is 1 to 1000 bytes.
- A datagram that is lost is not sent again, and datagrams can arrive out of order. The app puts them in order with the sequence number.
- A datagram with no bytes after the number is a sign of life. Each side sends one each second. The app does not get it.
- The code: iroh 1.5.0 gives `Connection::send_datagram`, `read_datagram` and `max_datagram_size`, and datagrams are on in its default settings. The first size of a packet is 1200 bytes (`INITIAL_MTU` of `noq-proto`), so a frame of 1000 bytes fits.
- A call on a path through a relay: a test of the core sends it through a shared relay with no direct path. A datagram is a QUIC packet like the others, so the relay forwards it. The relay speaks TCP to each device, so a lost packet holds the later ones back, and the delay grows.

### The states

A device is free, or it holds one call: it calls, it rings or it is in the call. The three count as busy.

What ends each state, and what each side learns (`CallEnd`):

- The caller calls each device of the friend that it knows, at the same time. The first device that accepts takes the call. The caller tells each other device that another device answered, and that device stops ringing.
- A decline on one device ends the call on each device.
- A device that holds a call answers "busy". The caller reports "busy" only if no device rang.
- A device rings for 45 seconds, then it says "no answer" and stops.
- The caller stops calling when the app drops the call. The connection closes, and each device stops ringing.
- In the call, each side can hang up. The other side learns it from the signal.
- A device is free at the moment when it knows the end of its call. It does not wait until the goodbye is delivered, so it can call and ring again at once. The time of quiet after a decline or no answer does not change.
- An offer from the device on the other side of the call that this device still holds means that the call ended there. This device waits at most 1 second for its own end of that call, and then it rings. Without this wait the new offer can arrive before the goodbye, and the answer is "busy".
- The call ends as lost when the connection closes, or when the other side sent no datagram for 10 seconds. A closed app closes the connection.
- A removal of the friend closes the connections to the devices of that person, so the call ends at once on both sides. The side that removed the friend learns "no longer a friend". The other side learns only that the connection was lost, as the rule of the removal says.
- A device in a call looks each second if the person is still a friend and if the friend revoked the device on the other side. If so, the call ends. An open connection to a device of a friend that was revoked later does not close by itself, so this look is what ends the call.

### Nothing before the accept

- The core gives no frame to the app before the accept: the call that carries the frames exists only after it.
- A device that rings reads the datagrams of the caller and drops them. At the accept it drops what is left in the buffer, and then it sends the accept.
- The app opens the microphone only after the accept, on both sides, and closes it when the call ends.

### The sound path

The sound is in Rust, in the crate `net-voice`. The first version had it in the web part of the app. It was measured and removed: the bare page in WebKitGTK took 137.5 ms from microphone to speaker, and a call took 185 to 203 ms from mouth to ear.

- The path is ready libraries and the glue between them: `cpal` opens the devices, `opus` is the codec, `rtrb` gives the ring buffers. `opus` builds the C library libopus from the copy of the source in `opusic-sys`. On Linux `cpal` uses the ALSA library of the system.
- The callback of a sound device only copies samples to and from a ring buffer. A worker thread runs the codec and gives the frames to the network.
- A device runs at its own rate and in its own sample format. `cpal` gives the default configuration of the device. On Linux that is 48 kHz when the device has it, then 44.1 kHz. On Windows it is the format that the system mixes the device in. The callback changes each sample to `f32` with the conversion of `cpal`. The worker resamples between the rate of the device and the 48 kHz of the codec with the crate `rubato`, in both directions: a sinc filter of 64 points, which adds 0.7 ms in each direction. A device at 48 kHz is not resampled.
- A device that goes away during a call ends the call. The stream of `cpal` reports the loss, the worker runs the sign of it one time, and the bridge hangs up. This side reads "The microphone or the speaker went away." and the other side reads that the friend ended the call. On a system with a sound server, as PipeWire or PulseAudio, the server moves the stream to another device and reports nothing, so the call goes on.
- The sound is mono at 48 kHz in the codec. Opus runs in the voice mode with frames of 10 ms. Each packet on the wire is 80 bytes, 64 kbit/s, whatever the sound is: the part on the size of a packet below gives the reason.
- The jitter buffer follows the network (task 3.2.3). On a steady network it holds `JITTER_FRAMES`, 2 frames, as the first version did, and a good call has no more delay than before.
  - The buffer gets the time from outside. Each packet gets its arrival time when `Voice::heard` takes it.
  - The depth grows when a packet comes after its turn: while the buffer plays, or while it waits empty for that packet. It grows at once, by one frame or to what the last 4 seconds say, if that is more: the difference between the latest and the earliest arrival against the sequence numbers, in frames, plus 1. A packet that never comes does not make the buffer deeper: a deeper buffer does not bring it back.
  - To grow, the buffer plays one concealed frame for each frame. After a wait with no sound it fills to the new depth.
  - The depth goes down one frame at a time, at most one in 500 ms, and only when 4 seconds passed with no late packet and each packet of these 4 seconds came 2 frames or more before its turn. The buffer skips one frame for it. After a hold of 300 ms the depth is back at 2 frames about 12.5 seconds later.
  - The ceiling is 20 frames, 200 ms. Above it a late packet is dropped, as before.
  - The worker gives the speaker one frame each time, also while the buffer waits (task 3.2.4). Before the first frame of a call and after a long hole it gives silence. So the ring of the speaker is never empty when the buffer starts, and the buffer holds its 2 frames on each device. Before this, a device that takes its samples in pieces of 256 took both frames at once, and the buffer played with no frame in hand: each lost packet made it wait, and the next packet was not there for a recovery.
  - The cost is a few milliseconds on a good call: in the model with pieces of 256 samples a frame reaches the speaker 18 to 22 ms after it arrived, and it was 14 to 18 ms. The person chose this.
  - When the buffer runs empty, the worker plays concealed frames while it fills again, for at most 6 frames, 60 ms. Their level goes down in a straight line and is zero at the end of the sixth. After that it is silence. The level of each frame starts where the frame before it ended, so the first frame after the silence starts at zero and there is no click.
  - Why not the measure alone: a sound device that gives its samples in pieces of 20 ms makes the arrival look uneven on a network that is steady, and the delay of a good call would grow. A packet that came too late is a fact.
- A lost frame is recovered when the next packet is already in the buffer. The encoder turns on the in-band error correction of Opus and names an expected loss of 7 %: a packet then carries a second, smaller copy of the frame before it. The decoder takes the missing frame from the next packet. It conceals only when the next packet is not there either.
  - On 29 seconds of recorded speech, each lost frame that was not silence had a copy in the next packet, 212 of 212. The recovered frame differed from the true one by 2 % of its energy, and the concealed one by 10 %.
- The size of a packet (task 3.2.5). The encoder runs with a variable bitrate, a target of 32 kbit/s, the signal set to voice and a limit of 80 bytes for a frame. The worker then pads each packet to 80 bytes with the padding of Opus itself (`opus_packet_pad`), which is a part of the packet: the decoder skips it, and a padded packet decodes to the same samples as the packet without its padding. A size that follows the speech tells what is said to anyone who sees the traffic, so the size on the wire is constant.
  - Why not a constant bitrate of 32 kbit/s, 40 bytes: a frame of the speech coder with its copy did not always fit. A tone of 1 kHz then came out at twice its level at 22 of 60 places of its start, with no loss at all. The other coder of Opus has no copy, and with an expected loss it gave a frame of zeros after a lost frame, 16 times in 306 losses on a steady sound.
  - Why not a constant bitrate with more room: at 48 kbit/s the tone still came out at twice its level at 14 of 90 places of its start. At 64 kbit/s it did not, but the frames of zeros after a lost frame stayed, 15 in 306.
  - With the setting of today the tone keeps its level at each of 90 places of its start, the steady sound has no frame of zeros after a lost frame, and each sound is coded by the speech coder.
  - Accepted: after a lost frame on a pure tone the peak can be above the clean sound, up to 0.95 of full scale for a tone of 0.5. A call carries speech.
  - The cost: a call sends 64 kbit/s for the sound, not 32 kbit/s. Speech is coded up to 12 kHz and not up to 20 kHz.
- The bridge opens the devices after the accept and closes them at each end of a call. A device that does not open ends the call with a sentence of `net-voice`.
- The devices sit behind the trait `Devices`. The implementation in memory, `memory::Memory`, exists only in a debug build. The tests of the crate and of the bridge use it, and no test opens a sound device.
- The test: a tone crosses a call between two nodes in both directions with the same frequency, with silence before the accept and after the end, and it still crosses at 5 % loss. It crosses with the same frequency when one side runs at 44.1 kHz. A device in memory that fails in a call ends the call on both sides and closes both microphones.
- Measured on one machine, with virtual devices on a private sound server: 48 ms from mouth to ear, median of 25 clicks, worst 49 ms. With one side at 44.1 kHz: 95.2 ms there and back, which is 48 ms in one direction, against 96.8 ms with both sides at 48 kHz. The bare pass of `cpal` alone, microphone to speaker, took 12.7 ms.
- Not built: echo cancellation, a bitrate that follows the network, marks of priority on the packets, the selection of a device, macOS.

### Ringing again and again

- A device holds one call at a time.
- After a call that the device did not take, the same person gets "too soon" for 10 seconds. The call was declined, was not answered, was stopped by the caller or was answered on another device: each counts.
- The person can remove the friend. That ends all of it.

### The public API

`node.call(person)` gives the `Call` or the `CallEnd`. `node.calls()` gives the `Calls`, and each `CallRequest` has `accept`, `decline` and `withdrawn`. A `Call` has `sender` with its `CallSender::send`, `recv`, `end`, `route`, `rtt` and `hang_up`. `CallEnd::explain` is the sentence for the person.

## Consequences

- A friend can make my device ring. Before this, a friend could only get an answer to a ping.
- The app must be open to take a call. Nothing rings in the background.
- Two persons reach each other on real networks on the same shared relay, or through the public services on both sides. A call needs one of the two.
- The core does not know the codec. Two versions of the app with different frames of sound would hear noise. The first version has one format: Opus, mono, 48 kHz, frames of 10 ms. A later format needs a field in the offer.
- A build needs `cmake`, a C compiler and, on Linux, the headers of ALSA. The `.deb` depends on `libasound2`. libopus has the BSD licence with 3 clauses, which is new in this repository.
- The loss of datagrams for the checks, `CallSender::lose`, exists only in a debug build.

## What stays open

- A call between two persons who each have a relay of their own. A call through the shared relay works.
- A call to an own device.
- Reconnection after a lost connection: the call ends, and the person calls again.
- A way to refuse the calls of one friend without removing the friend.
