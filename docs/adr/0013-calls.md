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
- The sender holds at most the frames of 200 ms of sound (task 3.2.7). The queue of datagrams of a node is 1540 bytes: 20 frames of 40 bytes, each with 5 bytes of head and 32 bytes that the queue counts for a datagram. When a new datagram does not fit, QUIC drops the oldest ones, so the new frame goes and the old one is lost. The setting is `datagram_send_buffer_size`, in one place, `call::endpoint`, which starts each of the four endpoints of `node.rs`, for each node and for both sides of a call. Only calls use datagrams in the core, so nothing else changes. The longest frame, 1000 bytes, fits.
  - The finding (task 3.2.6): the queue of iroh is 1 MiB, more than a minute of sound, and nothing was dropped from it. With a delay of 150 ms, a jitter of 40 ms and a loss of 5 % the congestion window fell to its floor of 2 packets, 2904 bytes. At 280 ms there and back that is about 10 kB/s. The sound is 9.2 kB/s on the wire, so frames waited in the queue and came up to 630 ms late. Almost all the silence was in the seconds in which the queue held 100 ms of sound or more.
  - Why 200 ms: it is the ceiling of the buffer of the receiver, and a frame that waited longer cannot be played. On the bench, in that network, 3 calls for each size, the silence in 30 seconds was 1873 to 1971 ms with the queue of 1 MiB, 2548 to 3139 ms with 30 ms, 1880 to 2915 ms with 60 ms, 1634 to 1919 ms with 130 ms and 1350 to 1443 ms with 200 ms. A short queue drops frames that the receiver could still play: with 60 ms a fifth of the frames did not arrive. The largest lateness went from 560 to 632 ms down to 371 to 384 ms.
  - With a loss of 10 % alone, and with the delay and the jitter alone, nothing is pushed out and the sound is as before.
  - Not taken: another congestion controller (iroh gives only the traits, so it needs a dependency on `noq-proto`, and BBR3 is marked as experimental there).
  - Not taken: a floor for the window (Cubic has no setting for it, so it is a controller of our own).
  - Not taken: a higher tolerance for packets out of order (the bench reorders more than a real network, and the gain there is not measured).
  - Not taken: frames of 20 ms (10 ms more delay, and the buffer of the receiver counts frames of 10 ms).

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
- A speaker that goes away during a call ends the call. The stream of `cpal` reports the loss, the worker runs the sign of it one time, and the bridge hangs up. This side reads "The speaker went away." and the other side reads that the friend ended the call. On a system with a sound server, as PipeWire or PulseAudio, the server moves the stream to another device and reports nothing, so the call goes on.
- The own microphone that gives nothing does not end the call, and the call screen says so (task 3.2.9). In the first real call one side ran the app as administrator on Windows, the system gave it no microphone, and the screen showed a normal call.
  - A microphone that does not open, or whose stream fails later, is reported by the devices and the speaker opens alone. The person still hears the friend. The screen reads the sentence of `MicrophoneNotice::Failed`, which says what to check.
  - A microphone that gives only exact zeros, or no sample at all, for the first 3 seconds that it is not muted gets the softer sentence of `MicrophoneNotice::Silent`. One sample that is not zero removes it for the rest of the call. Quiet sound is not zeros, so a quiet room gets no sentence.
  - A muted microphone gets neither sentence, and the muted time does not count to the 3 seconds.
  - `Voice::microphone` gives the state, the bridge reads it one time each second and puts the sentence of the core in the view of the call. Nothing of it goes to the other side.
- The person chooses the microphone and the speaker, and checks the microphone before a call (task 6.4.1). The app opened only the defaults of the system, and a person could not see before a call that they are heard.
  - `Devices::list` gives the devices of the system and opens none of them. A device is stored by the identifier of `cpal`, with its name for showing: two devices can have one name.
  - The choice is the file `sound` next to the node key: `SoundChoice` of the core reads and writes it. It is no part of the identity, and nothing sends it to another device or to another person.
  - A call opens the chosen devices. A chosen device that the system does not give now is no error: the default of the system opens, the line of the call reads the sentence of `SoundFallback`, and the stored choice stays. The list shows the stored name with a mark.
  - The Sound tab does not show the two lists now. On Linux `cpal` lists the names of ALSA, not the devices that the person knows: 64 speakers on one machine with two. The list of the sound server through the PulseAudio host of `cpal` was measured on a bench and not taken: there and back it gave 208 ms, not 102 ms, with holes in the voice. The core, the bridge and the file keep the choice, so the lists come back with a list that is right. Until then a call opens the default of the system, and a choice that was stored before stays in use.
  - `Meter` opens the microphone alone and gives one number from 0 to 1, the highest sample of the last 50 ms. No sample leaves `net-voice`. The bridge holds a `Meter` only while the Sound tab is open and no call goes on; it closes it before a call opens its own microphone. In a call the number comes from `Voice::level`, with no second opening.
  - `play_test_sound` plays a tone of 440 Hz for 0.4 s on the chosen speaker and opens no microphone. The bridge refuses it in a call.
  - The view of a call in the bridge holds the mute, the name of the friend and the time when the talk started, so the call bar and the small window of a call show one state (task 6.4.2, ADR 0009). A muted call gets no sentence about the microphone, and the bridge decides this, not a screen.
  - A change of the choice takes effect at the next call.
- A call is counted, second by second (task 6.4.3). When a call sounded bad, nobody could say why; on the bench, temporary counts found three defects in a day.
  - `net-voice` counts what its receiver sees, from the start of the call: frames played, frames concealed, silence, the sum of the waits of the played frames in the buffer, the largest lateness, and the frames and bytes sent. `Voice::numbers` gives the counts. They hold no sample.
  - `CallNumbers` of the core takes the counts one time each second, with the round trip and the path of the connection. It keeps the last minute and the totals of the call. It holds no name, no person, no key and no address, so its text cannot hold one. The numbers stay in memory: the bridge keeps the call that goes on and the last one that ended, and nothing writes them to disk or sends them.
  - "Sound lost" is the share of the frames of the last minute that had not come when they were played: the concealed frames.
  - "Sound waits" is the mean wait of the frames that were played in the last second.
  - "Mouth to ear" is an estimate: half of the round trip, the wait in the buffer, and the own sound path. The own path is 23.5 ms: mouth to ear on the devices in memory less the wait in the buffer of the same run, the mean of 5 phases of the speaker. Each own device that does not run at 48 kHz adds 5.7 ms, from the same run. A test holds both numbers within 1 ms. The estimate leaves out the sound devices and the system of both sides, the devices of the other side and a path that is not the same in both directions.
  - "The network is slow now: the sound comes late." comes when the sound waits 60 ms or more for 3 seconds in a row, and goes when it waits 40 ms or less for 5 seconds in a row. A steady network gives 15 ms.
  - "The network loses sound now." follows what the person hears: the share of concealed frames and silence in the last 5 seconds. It comes at 5 % or more for 3 seconds in a row and goes at 2 % or less for 5 seconds in a row. Each lost frame is a concealed frame now (task 3.2.10), so the share is the loss of the network. The model with the real buffer gives, in 20 minutes with 3 seeds: no sentence for 2 % of random loss, and the sentence for nearly the whole time for 5 % and for 10 %. Before task 3.2.10 a single lost frame was hidden, and 10 % of random loss gave no sentence.
  - A sentence does not flicker: a value between the two limits changes nothing. Lost sound is named before a slow network.
  - The words are for every person: "Good connection, direct", "Good connection, through a relay", or the path and the sentence. The numbers show only after the person turned them on, with the line `call-numbers: on` in the file of the sound choice. With the numbers off, no number leaves the bridge. A device does not change during a call.
- The app makes three sounds around a call (task 6.4.4). The app was silent: a friend called and nothing rang, and a person who called heard nothing until the answer.
  - Each sound is a few tones that the code makes. The repository and the package hold no sound file.
  - The patterns are numbers in one place, `crates/net-voice/src/app_sound.rs`: a frequency and a length for a tone, a length for a pause. Each sound has three variants there, and the app uses the first. The example `sounds` of `net-voice` plays one variant on the default speaker, for a person who chooses. No test and no check runs it.
  - A friend calls: 392 Hz for 350 ms, a pause of 150 ms, 523 Hz for 450 ms, a pause of 1250 ms, again each 2.2 seconds. The person calls and waits: 350 Hz for 1.5 seconds and a pause of 3.5 seconds, again. A call ends: 440 Hz for 250 ms, a pause of 100 ms, 294 Hz for 350 ms, one time. The person chose these three by ear from the variants.
  - Each tone starts and ends with a ramp of 15 ms, so nothing clicks. The peak is 0.33 of full scale and is fixed.
  - A sound plays on the chosen speaker, with the fallback of a call, and opens no microphone. It keeps 40 ms of sound ahead of the speaker, so it stops within that time when its reason is gone.
  - The bridge starts and stops a sound when the state of a call changes. The ring plays from the incoming call to the accept, the decline or the end; the 45 seconds are an end that the core gives. The tone of waiting plays from the start of the call to the answer or the end. The tones of the end play after a call that was answered and after an own call that got no answer, not after a ring that stopped.
  - No sound of the app plays over the sound of a call: the bridge waits until the speaker of the sound closed before it opens the sound of the call, and it starts no sound while the sound of a call is open. The tones of the end start after the sound of the call closed.
  - A speaker that does not open plays nothing and changes nothing in the call.
  - The person turns each sound on or off. The ring and the tone of waiting are on at the start, and the tones of the end are off. The file of the sound choice holds a line only for a value that is not the default: `sound-ring: off`, `sound-waiting: off`, `sound-ended: on`. A file of an older version reads as the defaults.
- The sound is mono at 48 kHz in the codec. Opus runs in the voice mode with a constant bitrate of 32 kbit/s and frames of 10 ms, so each frame is 40 bytes. At 24 kbit/s a tone that starts after silence came out at twice its level for some seconds.
  - A limit that is gone (tasks 3.2.8 and 3.2.10): with the error correction on, a steady pure tone that started after silence came out at twice its level for less than 700 ms, on 9 of 30 starts on Linux and on other starts on each other system. With the correction off the encoder no longer does it: on Linux the highest peak of the 30 starts is 0.66 for a level of 0.5, after silence and also when 10 ms of the tone came before the silence. The tests in `tests/codec.rs` hold each start under 0.7.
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
- A lost frame is concealed by the decoder. The encoder sends no second copy of a frame: the in-band error correction of Opus is off and the expected loss is 0 (task 3.2.10). The bitrate stays 32 kbit/s, constant, and a packet stays 40 bytes.
  - Until task 3.2.10 the correction was on, with an expected loss of 7 %: a packet of speech carried a smaller copy of the frame before it, and the receiver took a lost frame from the next packet when that packet was already in the buffer. The price was that speech was coded only up to 12 kHz.
  - What real calls showed: two people talked for 72 minutes while they played a game. 0.1 % of the sound was disturbed, and mouth to ear was 51 to 59 ms. Of about 1000 lost frames, 6 came back from the next packet. In an earlier call it was 59 of 356 and 56 of 740. A real network loses and delays packets in runs, and then the next packet is not there either. The voice sounded dull.
  - The model of loss of task 3.2.3 was too kind. It lost each packet by itself, with no relation to the packet before it, and in that model most lost frames had the next packet in the buffer. The decision for the correction stood on that model.
  - With the correction off, speech is coded up to 20 kHz again. On 29 seconds of recorded speech each packet was in the hybrid mode with 12 kHz before, and each is in the hybrid mode with 20 kHz now. A test holds the full band for a voice-like sound.
  - The delay did not grow: on the devices in memory, mouth to ear is 36.7 ms with both sides at 48 kHz, and it was 37.5 ms. With one side at 44.1 kHz it is 43.9 and 43.3 ms, and it was 44.2 and 44.1 ms.
  - The count of recovered frames is gone from the numbers of a call and from the copied text.
- The microphone of a call has a noise suppression (task 3.2.10). In the first long call the other side heard the fan, the keyboard and the room.
  - It runs on the side of the speaker, in the worker: after the resampler and before the encoder. The other side needs nothing for it, and the frames are sent as before.
  - The core has three values, `NoiseSuppression`: off, light and strong. Only the light one is built. The Sound tab shows one switch, "Noise suppression", with a line of the core that says what the value costs. The words "light" and "strong" show when a second mode exists.
  - The default is light. The file of the sound choice holds a line only for another value: `noise-suppression: off` or `noise-suppression: strong`. A file of an older version reads as light.
  - Light is a chain of three steps. First a high-pass filter at 90 Hz, of the fourth order, our own code: hum at 50 Hz falls by 20 dB, and a voice at 95 Hz keeps its level. Then the suppression of the crate `nnnoiseless`, a port of RNNoise to Rust. Then a soft gate, and at the end a limit to full scale, because the suppression can pass it.
  - The gate follows the voice probability that `nnnoiseless` gives for each frame. It is open while the probability was 0.5 or more in one of the last 30 frames, 300 ms. Then it goes down to -15 dB in 200 ms, never to zero. It opens in 5 ms. The probability of a frame comes 10 ms before its sound leaves the suppression, so the gate is open when a word starts.
  - The delay: `nnnoiseless` adds exactly one frame, 10 ms. On the devices in memory, mouth to ear is 46.5 ms with the light suppression and 35.7 ms without it, and the same difference with one side at 44.1 kHz. The own path of the numbers of a call adds the delay of the mode in use, so "Mouth to ear" counts it.
  - The cost: 0.03 ms of one processor core for a frame of 10 ms, on a Ryzen 7 9800X3D, in a release build. Off changes no sample, bit for bit.
  - On made-up sound: steady noise falls by 46 dB with the suppression alone and by 58 dB with the gate. A voice in noise keeps its level within 0.1 dB, its first 10 ms too, and the noise between the words falls by 46 dB. Clicks of 2 ms between two words fall by 18 dB with the suppression alone and by 30 dB with the gate; in a word they fall by 13 dB. A voice at -40 and at -50 dBFS keeps its level and the gate stays open.
  - On three real recordings of 10 seconds of speech with a fan, with the noise of a room and with keyboard clicks, the loudest sound in the pauses falls by 15, 25 and 8 dB. The gate adds almost nothing there: the pauses of running speech are shorter than its 300 ms. It works when a person does not speak for a longer time.
  - A pure tone is not a voice: the light suppression removes it. A test that sends a tone through a call turns the suppression off.
  - A change takes effect in a call, with no click. The new mode gets the microphone for 300 ms while the old one still runs. Then one frame of 10 ms fades from the old to the new. The two differ by 10 ms, so 10 ms of sound repeat or drop under the fade, and the level of that frame can dip by up to 3 dB.
  - The suppression runs also while the microphone is muted, so nothing fades in at the end of the mute. The level of the Sound tab and of `Voice::level` is the level after the suppression: a person sees what the friend hears.
  - A mode that does not start gives way to the next lighter one, down to off, and a call is never refused for it. The bar of the Sound tab then shows the sentence of `NoiseSuppression::instead`. A stored `strong` runs as light today.
  - Strong, DeepFilterNet3, is not built. It was measured for the plan: 30 ms of delay, 0.17 ms for a frame, 39 MB of memory, and about 39 MB more in the program. The crate of the project on crates.io is from 2022 and has no such model. The source of the project builds only with old versions of `tract` that fail the audit. A young fork on crates.io, `deep-filter-rt`, builds and passes the audit, and it has one maintainer. On made-up sound it turned a quiet voice at -40 dBFS down by 10 dB and muted one at -50 dBFS. A task of its own decides it.
  - Not measured: the engine of a model (ADR 0014) that answers during a call with the suppression on.
- The bridge opens the devices after the accept and closes them at each end of a call. A device that does not open ends the call with a sentence of `net-voice`.
- The devices sit behind the trait `Devices`. The implementation in memory, `memory::Memory`, exists only in a debug build. The tests of the crate and of the bridge use it, and no test opens a sound device.
- The test: a tone crosses a call between two nodes in both directions with the same frequency, with silence before the accept and after the end, and it still crosses at 5 % loss. It crosses with the same frequency when one side runs at 44.1 kHz. A device in memory that fails in a call ends the call on both sides and closes both microphones.
- Measured on one machine, with virtual devices on a private sound server: 48 ms from mouth to ear, median of 25 clicks, worst 49 ms. With one side at 44.1 kHz: 95.2 ms there and back, which is 48 ms in one direction, against 96.8 ms with both sides at 48 kHz. The bare pass of `cpal` alone, microphone to speaker, took 12.7 ms.
- Not built: echo cancellation, automatic gain, a suppression of the sound that comes in, a bitrate that follows the network, marks of priority on the packets, the selection of a device. On macOS the app builds and its package may ask for the microphone (task 6.5.1), and no call was made there yet.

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
