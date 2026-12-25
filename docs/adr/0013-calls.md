# 0013: a call with a friend

## Context

A person adds a friend and wants to talk to them: voice, two people, with the lowest delay that the network gives. The sound goes over the connection between the two devices, and that connection is direct when the network allows it.

This ADR says what the core does. The core carries bytes and knows nothing about sound. The codec, the microphone and the playback are in the app.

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
- Not checked: a call on a path through a relay. A datagram is a QUIC packet like the others, so the relay forwards it. The relay speaks TCP to each device, so a lost packet holds the later ones back, and the delay grows.

### The states

A device is free, or it holds one call: it calls, it rings or it is in the call. The three count as busy.

What ends each state, and what each side learns (`CallEnd`):

- The caller calls each device of the friend that it knows, at the same time. The first device that accepts takes the call. The caller tells each other device that another device answered, and that device stops ringing.
- A decline on one device ends the call on each device.
- A device that holds a call answers "busy". The caller reports "busy" only if no device rang.
- A device rings for 45 seconds, then it says "no answer" and stops.
- The caller stops calling when the app drops the call. The connection closes, and each device stops ringing.
- In the call, each side can hang up. The other side learns it from the signal.
- The call ends as lost when the connection closes, or when the other side sent no datagram for 10 seconds. A closed app closes the connection.
- A removal of the friend closes the connections to the devices of that person, so the call ends at once on both sides. The side that removed the friend learns "no longer a friend". The other side learns only that the connection was lost, as the rule of the removal says.
- A device in a call looks each second if the person is still a friend and if the friend revoked the device on the other side. If so, the call ends. An open connection to a device of a friend that was revoked later does not close by itself, so this look is what ends the call.

### Nothing before the accept

- The core gives no frame to the app before the accept: the call that carries the frames exists only after it.
- A device that rings reads the datagrams of the caller and drops them. At the accept it drops what is left in the buffer, and then it sends the accept.
- The app opens the microphone only after the accept, on both sides, and closes it when the call ends.

### Ringing again and again

- A device holds one call at a time.
- After a call that the device did not take, the same person gets "too soon" for 10 seconds. The call was declined, was not answered, was stopped by the caller or was answered on another device: each counts.
- The person can remove the friend. That ends all of it.

### The public API

`node.call(person)` gives the `Call` or the `CallEnd`. `node.calls()` gives the `Calls`, and each `CallRequest` has `accept`, `decline` and `withdrawn`. A `Call` has `sender` with its `CallSender::send`, `recv`, `end`, `route`, `rtt` and `hang_up`. `CallEnd::explain` is the sentence for the person.

## Consequences

- A friend can make my device ring. Before this, a friend could only get an answer to a ping.
- The app must be open to take a call. Nothing rings in the background.
- Two persons reach each other on real networks only through the public services, until task 4.2.1 is done. So a call needs them on both sides.
- The core does not know the codec. Two versions of the app with different frames of sound would hear noise. The first version has one format. A later format needs a field in the offer.
- The loss of datagrams for the checks, `CallSender::lose`, exists only in a debug build.

## What stays open

- A call through an own relay (task 4.2.1).
- A call to an own device.
- Reconnection after a lost connection: the call ends, and the person calls again.
- A way to refuse the calls of one friend without removing the friend.
