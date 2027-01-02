# 0014: a model that runs on the machine of the person

## Context

The app will get an assistant. Before any action of an assistant, one question needs an answer. Does an engine for a language model build for our three systems and ship inside our package? Does it run a model on an ordinary machine without a graphics card?

This ADR covers only that question. The app gets a list of models, a download, a start and one trial answer. It does not understand a request and does nothing for the person.

Three kinds of statement appear below. "The code" means that the source says it. "The test" means that a test ran it. "Not checked" means that neither is true.

## Decision

### The engine

- The engine is llama.cpp, through the crate `llama-cpp-2` 0.1.161 (MIT or Apache-2.0, kept up by utilityai). The crate `llama-cpp-sys-2` carries the source of llama.cpp (MIT) and builds it with `cmake`. It makes the bindings with `bindgen`, so each machine that builds it needs `libclang`.
- The build has the default features of the crate off. So it has no graphics card, no OpenMP and no shared library: the engine is one static program, and it uses the processor only. The code also asks for zero layers on a graphics card.
- On x86-64 the engine is built for AVX2, FMA, F16C and BMI2. A processor made since about 2013 has them. The program checks the processor before it loads a model. Without them it says so and ends: the tab shows one sentence.
- Our code has no `unsafe`. The safe API of the crate is enough.

### Where the engine runs

- The engine is a program of ours, `the-net-engine`, in the crate `crates/net-engine`. The app starts it, and it is not part of the process of the app.
- The program gets one argument: the path of the model file. It gets an empty environment. It gets no path of the identity, no key and no setting.
- The program and the app talk only over the standard input and output of the program, in lines of JSON. The app writes a request with the count of threads and the most tokens. The program writes `loaded` one time. For each request it writes the pieces of the answer and then `done` with the count of tokens and the time. A failure is `failed` with one of three reasons. There is no socket and no port.
- The program opens no network. The crate builds llama.cpp with its download code off (`LLAMA_CURL=OFF`), and our code of the program has no network call.
- **No sandbox of the system holds the program.** It runs with the rights of the person. What cuts it off is the empty environment, the one argument and the lack of network code. A sandbox of each system is a later task.
- The program ends when its input closes. So it does not stay after the app.

### If the engine dies

- The app watches the program. When the program ends by itself, the tab says that the model stopped, and the rest of the app goes on. A test kills the program during a call: the call goes on.
- A failure of one request, for example a request that is too long, does not end the program.

### The threads

- The engine uses half of the processor cores of the machine, and at least one. The count is `Machine::engine_threads` in the core, and the cores are the physical cores, not the logical processors.
- The reason is the call. The worker of the sound needs a core at each moment. With half of the cores free, a model that answers does not take the processor from a call.

### The models

The list is part of the app: `ModelList::built_in` in the core. It has three models, for three kinds of machine. All three come from Qwen itself, under Apache-2.0, and need no account.

| Model | File | Size | Memory, measured | For a machine with |
| --- | --- | --- | --- | --- |
| Qwen3 0.6B, Q8_0 | `Qwen3-0.6B-Q8_0.gguf` | 639,446,688 bytes | 0.68 GB | about 8 GB |
| Qwen3 1.7B, Q8_0 | `Qwen3-1.7B-Q8_0.gguf` | 1,834,426,016 bytes | 1.85 GB | about 16 GB |
| Qwen3 4B, Q4_K_M | `Qwen3-4B-Q4_K_M.gguf` | 2,497,280,256 bytes | 4.2 GB | more |

- Each address names a commit of the repository at `huggingface.co/Qwen`, so the file behind it does not change. The list holds the SHA-256 of each file.
- A model is recommended for a machine that has at least 0, 12 or 24 GiB. A model that needs more than half of the memory of the machine is marked as too large, and the person can still choose it.
- FunctionGemma 270M is not in the list. Google gives it only after a login, and its licence is the Gemma terms, with rules of use.
- Qwen3 thinks before it answers by default. The trial turns this off in the way that the card of the model gives: the text ` /no_think` follows the request. The model then writes an empty block of thinking, and the client of the engine takes that block away.
- The sampling of the trial is the one that the card gives for an answer without thinking: temperature 0.7, top-p 0.8, top-k 20.

### The only file that the app loads

- The app loads only a file of its list that gave the SHA-256 of the list. No command takes a path or an address: a command takes the short name of a model, and a name outside the list is refused.
- The check reads the whole file after a download. It leaves a small note with the hash, the size and the time of the file. A later look reads the note, and it reads the whole file again when the size or the time changed.
- A file with another hash is deleted, and the tab says so.

### The download

- The client is `reqwest`, which iroh brings already. It checks the certificate of a host with the certificate store of the system.
- The file grows as `<name>.part`. A download that starts again asks the host for the rest with `Range`. So "Pause" keeps the part, and a part that an earlier run of the app left is continued.
- Before a download the app looks at the free space where the models lie. Too little space: no request to the host, and a sentence with the size that is needed and the size that is free.
- A connect waits 20 seconds at most, and a silent host 30 seconds.

### The consent

- The app fetches nothing before the person agreed. The answer is a file next to the node key, `node.models`, and the app asks one time.
- The notice names two hosts: `huggingface.co` and `cdn.hf.co`. The first one passes the download on to the second. Both see the internet address of the machine and the file that it fetches. The notice says so. It does not say "and nothing else".
- The download sends no key, no name and no identity. After it, the model works without any network.
- This is the only request to the outside in this part of the app. The machine itself makes a DNS query and an HTTPS connection for it, not the node. The rule that a node on own relays makes no DNS query is about the node.

### Where the models lie

- `~/.thenet-models`, or the directory that `NET_MODELS_DIR` names. It is outside the directory of the identity, so a backup or a removal of one does not touch the other.
- "Delete the model" removes the file, a part and the note of the check. The tab shows the path of each file.

### Leaving the tab

- The app stops the program when the person leaves the tab. It kills the process and waits for its end, so the memory is free when the command returns. Measured on Linux: 18 to 61 ms, by the size of the model.
- A download goes on when the person leaves the tab.

### The packages

- The program is a sidecar of Tauri: `bundle.externalBin`. `app/scripts/engine.mjs` builds it in the main workspace and puts it in `app/src-tauri/binaries`, with the target in its name.
- The Windows installer puts it next to `the-net.exe`. The dmg holds it in `Contents/MacOS`, as one file for both processors, signed with the app. A Linux build has it next to the program.
- The licence of llama.cpp is in `licenses/` of each build.

## What was measured

On the machine of the developer, Linux, Ryzen 7 9800X3D with 8 cores, 4 threads for the engine, the graphics card not used:

| Model | Load time | Memory of the engine | Speed |
| --- | --- | --- | --- |
| Qwen3 0.6B | 0.12 s | 0.68 GB | 81 tokens per second |
| Qwen3 1.7B | 0.15 s | 1.85 GB | 26 tokens per second |
| Qwen3 4B | 0.96 s | 4.2 GB | 19 tokens per second |

The load time is with the file in the cache of the system. The program for Linux is 5.4 MB.

## Not checked

- Nobody ran the engine on Windows or on macOS by hand. The tests of the CI start it there with a model of 1.2 MB.
- No run on a machine with 8 GB, and none on a processor without AVX2.
- The three real models are not part of any test: no test fetches anything from the internet.

## Tests

- `crates/net-core/src/model/tests.rs`: the list, the fit for a machine with a given memory, the threads, the check of a file, the room, the consent and its bytes, the sentences.
- `crates/net-model/src/download/tests.rs`: the download against a host on 127.0.0.1: the whole file, a cut connection, a pause, a host without ranges, a refusal, a file that is too long or too short.
- `crates/net-engine/tests/engine.rs`: the real program with `stories260K.gguf`, a model of 1.2 MB that is in the repository: an answer, a second request, a request that is too long, a file that is no model, the death of the program.
- `app/src-tauri/src/tests/model.rs`: the same through the commands of the app, with the host on 127.0.0.1 and the real program.
- `app/ui/src/Assistant.test.tsx`: each state of the screen.
