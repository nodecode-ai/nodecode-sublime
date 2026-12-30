# Nodecode for Sublime Text 4

Zero-dependency Sublime Text 4 plugin for [Nodecode](https://nodecode.ai/) and [Cyber v1](https://nodecode.ai/cyber) - run authorized security audits, code explanations, Q&A, and single-undo in-place edits directly from the Command Palette.

Built with Python 3.8+ standard library modules only (`urllib`, `ssl`, `json`, `threading`). Works on Linux, macOS, and Windows with Sublime Text 4 (`>=4000`), and supports any HTTPS or localhost OpenAI-compatible API endpoint.

## Privacy & Data Transmission

Because this plugin talks to a remote LLM API when configured, it enforces strict opt-in transmission rules:

- **Explicit user invocation only:** Nothing is ever sent automatically on keystrokes, file opens, saves, or in the background. Code leaves your machine only when you explicitly run a `Nodecode:` command.
- **Sensitive-file guardrail:** Files matching `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*id_rsa*`, `*id_ed25519*`, `*.kdbx`, `*credentials*`, or `*secret*` are blocked from transmission by default (`block_sensitive_files: true`).
- **Architectural Zero Data Retention:** By default requests go to `https://api.nodecode.ai/v1` (operated by Foresight Labs, based in the EU, with architectural memory-only [Zero Data Retention](https://nodecode.ai/zero-data-retention) and [Privacy Policy](https://nodecode.ai/privacy)). You can point `base_url` at any self-hosted (`http://127.0.0.1` / `localhost`) or HTTPS OpenAI-compatible server.
- **No local path leakage & redacted errors:** Optional `prompt_cache_key` values are SHA-256 hashed before sending. API keys can be stored in the `NODECODE_API_KEY` environment variable instead of Sublime settings and are scrubbed from all error messages.

## Features

- **Authorized Security Audit (`Nodecode: Security Audit Selection or File`)** - structured security and code review (severity, symbol/line references, concrete fixes) streamed into a Markdown scratch tab or output panel.
- **Ask & Explain (`Nodecode: Ask About Selection or File...`, `Nodecode: Explain Selection`)** - ask questions or break down selected code and edge cases without leaving Sublime Text.
- **In-Place Edit (`Nodecode: Edit Selection...`)** - rewrite a selected region according to your instruction; strips reasoning blocks and Markdown fences cleanly, checks that the buffer did not change mid-flight, and applies atomically for single-step Undo.
- **Native Cyber v1 Reasoning & Prefix Caching** - configurable `reasoning_effort` (`none`, `low`, `medium`, `high`), optional `<details>` reasoning output (`include_thinking`), hashed `prompt_cache_key`, live cached-token and USD metering ([Pricing](https://nodecode.ai/docs/pricing)), and optional `max_cost_per_request_usd` pre-flight cap.
- **Cooperative Cancel & Connection Check** - cancel streaming requests anytime (`Nodecode: Cancel Active Request`) and verify `/v1/models` connectivity (`Nodecode: Check API Connection`).

## Installation

### Via Package Control

1. Open the Command Palette (`Ctrl+Shift+P` on Linux/Windows, `Cmd+Shift+P` on macOS).
2. Run **Package Control: Install Package**.
3. Search for **Nodecode** and press Enter.

### Manual Installation

Clone this repository into your Sublime Text `Packages` directory under the folder name `Nodecode`:

```bash
git clone https://github.com/nodecode-ai/nodecode-sublime.git Nodecode
```

## Configuration

Open **Preferences: Nodecode Settings** from the Command Palette (or **Preferences -> Package Settings -> Nodecode -> Settings**).

Recommended: export your key in your shell environment rather than writing it to disk:

```bash
export NODECODE_API_KEY="nc_..."
```

Or configure it in your user `Nodecode.sublime-settings`:

```json
{
	"api_key": "",
	"api_key_env": "NODECODE_API_KEY",
	"base_url": "https://api.nodecode.ai/v1",
	"model": "nodecode-cyber-v1",
	"reasoning_effort": "medium",
	"include_thinking": false,
	"stream": true,
	"max_cost_per_request_usd": 0.25,
	"block_sensitive_files": true,
	"output_target": "view"
}
```

### Key Settings

| Setting | Default | Description |
| --- | --- | --- |
| `api_key` | `""` | API key (leave blank to read `api_key_env`). |
| `api_key_env` | `"NODECODE_API_KEY"` | Environment variable checked when `api_key` is empty. |
| `base_url` | `"https://api.nodecode.ai/v1"` | HTTPS OpenAI-compatible API URL (or `http://localhost` / `127.0.0.1`). |
| `model` | `"nodecode-cyber-v1"` | Model ID passed to `/chat/completions`. |
| `reasoning_effort` | `"medium"` | Reasoning depth: `"none"`, `"low"`, `"medium"`, or `"high"`. |
| `include_thinking` | `false` | Show model reasoning inside a `<details>` block for Ask/Explain/Audit. |
| `stream` | `true` | Stream SSE chunks incrementally into the output buffer. |
| `enable_prompt_cache_key` | `true` | Send hashed per-workspace `prompt_cache_key` for prefix cache reuse. |
| `max_input_chars` | `120000` | Truncation cap for attached buffer content (`0` disables). Edit Selection refuses a larger selection. |
| `max_cost_per_request_usd` | `null` | Optional pre-flight worst-case USD cap before sending a request. |
| `block_sensitive_files` | `true` | Refuse to send files matching `blocked_filename_patterns`. |
| `output_target` | `"view"` | `"view"` (new Markdown scratch tab) or `"panel"` (bottom output panel). |

## Commands

All commands are available from the Command Palette and **Tools -> Nodecode**:

- `Nodecode: Ask About Selection or File...` (`nodecode_ask`)
- `Nodecode: Security Audit Selection or File` (`nodecode_security_audit`)
- `Nodecode: Explain Selection` (`nodecode_explain_selection`)
- `Nodecode: Edit Selection...` (`nodecode_edit_selection`)
- `Nodecode: Cancel Active Request` (`nodecode_cancel`)
- `Nodecode: Check API Connection` (`nodecode_check_connection`)
- `Preferences: Nodecode Settings`

### Optional Key Bindings

This package does not register default key bindings so it never conflicts with your setup. Add entries to **Preferences -> Key Bindings** if desired:

```json
[
	{ "keys": ["ctrl+alt+n", "a"], "command": "nodecode_ask" },
	{ "keys": ["ctrl+alt+n", "s"], "command": "nodecode_security_audit" },
	{ "keys": ["ctrl+alt+n", "e"], "command": "nodecode_edit_selection" },
	{ "keys": ["ctrl+alt+n", "x"], "command": "nodecode_cancel" }
]
```

## Links & Documentation

- [Nodecode](https://nodecode.ai/) - AI coding harness and inference API
- [Cyber v1](https://nodecode.ai/cyber) - Model overview and benchmarks
- [Cyber v1 API Docs](https://nodecode.ai/docs/cyber) - Endpoints, reasoning, and prompt caching
- [Nodecode CLI Install](https://nodecode.ai/docs/install) - Standalone terminal harness
- [Pricing](https://nodecode.ai/docs/pricing) - Transparent token and cache pricing
- [Zero Data Retention](https://nodecode.ai/zero-data-retention) - Memory-only inference architecture
- [Privacy Policy](https://nodecode.ai/privacy)

## License

MIT - Copyright (c) 2026 Foresight Labs.
