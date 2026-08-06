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

## Features

- **Rename all subroutines** — sends the decompiled binary context to the selected model and applies descriptive names to discovered `sub_...` functions. The plugin can run a second pass for functions missed by the first response and displays a final summary.
- **Rename variables & annotate APIs** — analyzes the current pseudocode function, renames local variables and global symbols, optionally renames the function itself, adds a function summary, and places inline comments on relevant API/algorithm call sites.
- **Recover types and prototypes** — infers high-confidence local variable types and a useful C function prototype, then applies them through the IDA/Hex-Rays type system without overwriting existing user-defined types.
- **Annotate logic blocks** — adds concise comments to important guards, loops, branches, parsing steps, error paths, and returns using basic-block addresses from the function CFG.
- **Ask a custom question** — ask an open-ended question about the current function in the language you use. The answer is shown in IDA and written to the plugin log.
- **Caller/callee context** — prompts include cross-reference context and selected API/library information to improve analysis quality.
- **Multiple model backends** — use the included local endpoint or configure Gemini, DeepSeek, or OpenAI with an API key.
- **Non-blocking requests** — model requests run in a worker thread while IDA API updates are synchronized on the main thread.
- **Linux-native temporary files and persistence** — temporary analysis files use `/tmp`, while model selection and API keys use IDA's registry API.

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

1. Open `Edit → BinaryLens`.
2. Choose `Rename all subroutines`, `Rename variables & Annotate APIs`, or `Ask custom question about function...`.
3. For pseudocode-specific actions, you can also right-click inside a Hex-Rays pseudocode view and select the BinaryLens action.

The plugin writes diagnostic output to `BinaryLensLog.txt` in IDA's current working directory. Check this file when a request fails or a model response cannot be parsed.

## Compatibility and limitations

- The current CMake build is for Linux x86_64 and IDA Pro 9.3.
- Hex-Rays decompiler access is required for all analysis actions.
- Requests include large decompiled contexts, so processing time and token usage depend on the size of the binary/function and the selected model.
- The local backend must be running before an analysis action is started.
- Model output is applied to the IDB. Review AI-generated names, comments, and summaries before relying on them in a report.

## Repository layout

```text
src/                 Plugin source and AI prompts
src/helper/          HTTP, JSON, persistence, logging, and Linux helpers
src/plugin/          IDA actions and analysis workflows
CMakeLists.txt       Linux build configuration
ida-plugin.json      IDA plugin metadata
imgs/showcase.gif    Feature preview
```

## License

See [LICENSE](LICENSE).
