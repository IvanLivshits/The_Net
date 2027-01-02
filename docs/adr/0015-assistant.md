# 0015: the assistant does what a person asks in words

## Context

The Assistant tab can download and run a model, and it did nothing with it. The first thing that it does: a person writes "call Igor", the app pings Igor, and it calls if Igor answers (task 7.1.2).

Words can ask for anything. So the design starts from what the assistant may do, and not from what it understands.

## Decision

### An intent is a closed set

`Intent` in `net-core` is one of five values: ping a friend, call a friend, hang up, say what the assistant can do, not understood. No value holds free text. A friend in an intent is a `PersonId`, and it is one of the friends that went in.

`NotUnderstood` says why: the words are no request, no friend fits the name, or several friends fit.

### Understanding is one interface

`Understand` takes the words of the person and the friends, each with the identity and the name. It gives an `Intent`. The first implementation is `Rules`. A model gets the same interface in a later task, and nothing after the interface changes for it.

### The rules

- The verb is the start of the request. Everything after it is the text of a name.
- Before the verb the rules skip these words: please, pls, пожалуйста, плиз. They skip nothing else: "can you call Igor" is not understood.
- Call: call, ring, dial, phone, позвони, позвонить, набери, вызови, звони.
- Ping: ping, check, пингани, пингуй, пинг, проверь.
- Hang up: hang up, end the call, end call, stop the call, положи трубку, повесь трубку, сбрось, заверши звонок, отбой. The request holds nothing after these words.
- What the assistant can do: help, what can you do, помощь, что ты умеешь.
- The case of a letter and a mark at the edge of a word change nothing.

### The name of a friend

- Before the comparison the text and each name go through one table from Cyrillic letters to Latin letters, in lower case. The soft sign and the hard sign give nothing. So "Игорь" and "Igor" are the same text, and "позвони Игорю" finds a friend stored as "Igor".
- A friend fits when the name starts with the text.
- A friend fits also when the name and the text share a start of 3 letters or more and each has at most 2 more letters of the same word. This is for the endings of Russian: "Игорю" gives "igoryu", and "igor" is its start.
- A name that is equal to the text wins over the names that only fit.
- One friend fits: that friend. Several fit: the answer asks which one and lists the names. None fits: the answer says so.
- The assistant keeps no open question. The next request is a new request.

### The name is data

A name is compared with the text after the verb, and it is never read as a request. A friend with the name "Igor and hang up" is called by "call Igor and hang up". The same words with no verb at the start are no request.

### The list of actions is in the bridge

The bridge holds a constant list: ping, call, hang up, say what the assistant can do. Before an intent runs, the bridge checks two things, whatever made the intent:

- The action of the intent is in the list.
- The friend of the intent is among the friends of the node now.

An intent that fails one check is refused with the sentence "The app does not let me do this." and nothing runs.

### The actions are the buttons

The assistant calls the same functions of the bridge as the buttons of the Friends tab: the ping, the start of a call, the hang-up. So a device gets from the assistant what its buttons give. A device with the limited role pings and calls a friend, by a button and in words. It adds and removes no friend, and the assistant has no such action.

### A call in words

- The app pings first, with the limit of a ping: 15 seconds.
- The friend answers: the call starts, as from the button.
- No answer: no call, and the answer says that the friend did not answer the ping.
- This device is in a call, calls or rings: the call is refused with a sentence, before a ping.
- "Hang up" ends the call that goes on, and it cancels a call that rings out.
- A friend calls this device: "hang up" does nothing. The answer says that a friend is calling and that the call bar answers or declines.

### The exchange

The bridge keeps the words of the person and the answers, at most 50 turns, in memory only. The exchange stays when the person leaves the tab, and it is gone when the app closes. A request is cut at 500 characters.

### The sentences

Each sentence of the assistant is in `net-core`, in `AssistantAnswer::explain`. The result of a ping is the sentence of the ping itself. A failure of an action is the sentence that the button of that action shows.

### The screen

The Assistant tab shows a field, a button and the exchange above the part about the model. They work with no model on the machine and before the consent for a download.

## Not in this task

The model in the chain, voice input, help about the app, the devices, anything about friends beyond a ping and a call, memory between runs.

## Not checked

- Nobody used the assistant in the running app by hand.
- The table of letters is a plain one. A friend stored as "Julia" is not found by "Юлия", because the table gives "yuliya".

## Tests

- `crates/net-core/src/assistant/tests.rs`: each verb in both languages, the case, the start of a name, a name in the other script, the endings, several friends, no friend, a name that holds a verb, the words of politeness, a text that is no request, each sentence.
- `app/src-tauri/src/tests/assistant.rs`: a ping that is answered and a call that starts, a ping that is not answered, a call during a call, the hang-up of a call that goes on and of one that rings out, a call that rings in, an intent outside the list, a friend outside the friends, a device with the limited role, the 50 turns.
- `app/ui/src/Assistant.test.tsx`: the field, the exchange, the question "which one", a request that runs, a machine with no model.
