# BinaryLens

BinaryLens is an AI-assisted reverse-engineering plugin for IDA Pro. It uses an OpenAI-compatible chat-completions API to help explain Hex-Rays pseudocode, rename functions and variables, annotate API and algorithm usage, and answer questions about a selected function.

> This branch targets **Linux x86_64 with IDA Pro 9.3**.

![BinaryLens showcase](imgs/showcase.gif)

## Before and after

BinaryLens turns low-level Hex-Rays output into a more readable analysis by adding a function summary, identifying important APIs and helper routines, renaming the function and variables where the model can infer their purpose, and preserving the original control flow for review.

| Before | After |
| --- | --- |
| ![Hex-Rays pseudocode before BinaryLens](before.png) | ![Hex-Rays pseudocode after BinaryLens](after.png) |

In this example, an anonymous `sub_402306` routine becomes `TrimStringView`, with the trimming behavior, helper calls, and relevant API context documented directly in the pseudocode view. The generated names and comments are suggestions for the analyst and should still be reviewed before being used as final conclusions.

## Analysis modes

BinaryLens uses one recovery pipeline and lets you choose how far it should traverse:

- **Recover Current Function** — analyzes only the function currently open in Hex-Rays. It can recover the function name, prototype, local/global names, high-confidence types, summary, API explanations, and comments for important CFG blocks.
- **Recover Current Call Tree (Bottom-Up)** — starts at the current function, follows reachable internal callees, processes leaf functions first, and then re-decompiles callers with the recovered callee contracts. Recursive cycles are detected and broken deterministically so the run can continue.
- **Recover Entire Binary (Bottom-Up)** — builds the internal call graph for the whole binary and processes functions from leaves toward callers. External/library functions are treated as terminal dependencies instead of being sent for recovery.
- **Ask AI About Current Function** — answers a question about the selected function using its pseudocode, CFG, callers, callees, and API context. It does not modify the IDB.

All three recovery modes apply changes through IDA/Hex-Rays on the main thread. Existing user-defined types are preserved, and low-confidence prototypes/types are skipped instead of being forced into the IDB.

### Struct and split-variable recovery

Recovery extracts constant-offset object accesses such as `*(_DWORD *)(obj + 0x8)` and indexed accesses such as `*((_QWORD *)obj + 2)` as evidence. The model can group non-conflicting offsets into a struct candidate, infer field names/types, and bind a high-confidence pointer candidate back to a Hex-Rays local variable. Candidates with missing bindings, overlapping fields, or low confidence remain evidence and are not applied automatically.

This conservative behavior is intentional for stack locals: three nearby locals are not merged merely because they are adjacent. They must share storage/data-flow evidence, and user-defined types are never overwritten.

## Evidence-grounded output

The recovery prompt requires every explanation to cite concrete evidence from the function: an address, variable, comparison, constant, call target, buffer, return value, data flow, or caller/callee effect. Generic sentences such as “this function processes data” are rejected. If the model lacks proof, it must return `insufficient evidence` with low confidence.

BinaryLens validates the structured response and sends one repair request when the first answer is incomplete or low-signal. Before applying it, the plugin removes Markdown fences and list noise, keeps INI values single-line, limits comment length, deduplicates comments, and separates summary, evidence, side effects, failure conditions, and the next analyst action.

Additional features:

- API/algorithm explanations are attached to matching call sites when the target can be located.
- Important guards, loops, branches, error paths, and returns receive one concise CFG-addressed comment.
- Requests run in worker threads while IDA updates are synchronized on the main thread.
- Use the included local endpoint or configure Gemini, DeepSeek, or OpenAI with an API key.

## Requirements

- Linux x86_64
- IDA Pro 9.3 with the Hex-Rays decompiler
- IDA SDK matching the installed IDA version
- CMake 3.16 or newer
- A C++17 compiler
- OpenSSL development libraries

On Debian/Ubuntu, install the build dependencies with:

```bash
sudo apt install build-essential cmake libssl-dev
```

## Build from source

Set `IDA_SDK_DIR` to the root of the IDA SDK checkout and `IDA_DIR` to the IDA Pro installation directory. `IDA_DIR` must contain `libida.so`.

```bash
cmake -S . -B build \
  -DIDA_SDK_DIR=/opt/ida-pro-9.3/ida-sdk \
  -DIDA_DIR=/opt/ida-pro-9.3

cmake --build build --parallel
```

The plugin is generated at `build/BinaryLens.so`. Install it into the IDA plugins directory:

```bash
mkdir -p ~/.idapro/plugins
cp build/BinaryLens.so ~/.idapro/plugins/
```

If your IDA installation uses a different user plugin directory, copy the file to that directory instead. Do not commit the generated `build/` directory.

### Update an existing installation

After rebuilding, replace the installed plugin and restart IDA so the shared library is unloaded and loaded again:

```bash
cmake --build build --parallel
cp build/BinaryLens.so ~/.idapro/plugins/BinaryLens.so
```

If the plugin does not appear, verify that the destination is the user plugin directory used by your IDA installation. The active menu is `Edit → BinaryLens`; old `Rename all subroutines` and `Rename variables & Annotate APIs` actions are no longer used.

## Configure a model

The default model is the local `ag/gemini-3-flash-agent` endpoint:

```text
http://127.0.0.1:20128/v1/chat/completions
```

The local service must expose an OpenAI-compatible API. No API key is required by BinaryLens for this default backend.

For remote models, open:

```text
Edit → BinaryLens → Select model
```

Supported model entries:

| Provider | Model | API key menu |
| --- | --- | --- |
| Local | `ag/gemini-3-flash-agent` | Not required by default |
| Google | `gemini-2.5-pro` | `Gemini → Set API key` |
| DeepSeek | `deepseek-chat` | `Deepseek → Set API key` |
| OpenAI | `gpt-5` | `OpenAI → Set API key` |

BinaryLens routes requests to the provider endpoint based on the selected model and sends the key as a Bearer token. Do not place API keys in source files or commit them to the repository.

## Use the plugin

After opening a binary and allowing Hex-Rays to decompile the target function:

1. Open a Hex-Rays pseudocode view for the function you want to recover.
2. Open `Edit → BinaryLens` and choose one of the four analysis modes.
3. Use `Recover Current Call Tree` when the current function depends on unnamed helpers; use `Recover Entire Binary` for a full call-graph pass.
4. For function-scoped actions, you can also right-click inside the pseudocode view and select BinaryLens.

For a bottom-up run, the scheduler follows `caller → callee` edges in reverse: it recovers leaf callees first, applies their names/types/prototypes, then sends the caller with compact callee contracts in its context. A recursive component is processed through a deterministic cycle breaker and does not cause the run to stall.

The plugin writes diagnostic output to `BinaryLensLog.txt` in IDA's current working directory. Check this file when a request fails or a model response cannot be parsed.

## Compatibility and limitations

- The current CMake build is for Linux x86_64 and IDA Pro 9.3.
- Hex-Rays decompiler access is required for all analysis actions.
- Current-function requests include the function and its local context. Bottom-up modes send each function separately and pass compact recovered callee contracts upward, so the entire binary is never placed in one model request.
- Large binaries can still require many model requests in `Recover Entire Binary`; monitor `BinaryLensLog.txt` for progress and failures.
- The local backend must be running before an analysis action is started.
- Model output is applied to the IDB. Review AI-generated names, comments, and summaries before relying on them in a report.

## Model input and applied output

Each recovery request contains the current function's Hex-Rays pseudocode, caller/callee xrefs, a CFG/basic-block map, and—during bottom-up recovery—short summaries and prototypes of already recovered callees. It does not send the entire binary in one request.

The model returns structured INI fields such as `name`, `prototype`, `summary`, `evidence`, `side_effects`, `failure_conditions`, `analyst_action`, API explanations, variable types, and CFG block comments. BinaryLens applies only parseable, confidence-checked fields and keeps existing user-defined types intact.

## Repository layout

```text
src/                 Plugin source and AI prompts
src/helper/          HTTP, JSON, persistence, logging, and Linux helpers
src/plugin/          IDA actions and analysis workflows
tests/               IDA-independent struct evidence and layout tests
CMakeLists.txt       Linux build configuration
ida-plugin.json      IDA plugin metadata
imgs/showcase.gif    Feature preview
```

## License

See [LICENSE](LICENSE).
