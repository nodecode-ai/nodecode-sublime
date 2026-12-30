"""Sublime Text 4 plugin for Nodecode Cyber v1 and OpenAI-compatible LLM APIs."""

import os
import threading
from typing import Any, Dict, List, Optional, Tuple

import sublime
import sublime_plugin

from .nodecode_lib.client import (
    NodecodeClient,
    NodecodeError,
    RequestCancelledError,
    check_preflight_cost_cap,
    format_usage_summary,
    resolve_api_key,
)
from .nodecode_lib.guards import (
    DEFAULT_BLOCKED_PATTERNS,
    build_prompt_cache_key,
    extract_code_replacement,
    is_blocked_path,
    redact_secrets,
    truncation_notice,
)
from .nodecode_lib.prompts import (
    build_ask_messages,
    build_edit_messages,
    build_explain_messages,
    build_security_audit_messages,
)


SETTINGS_FILE = "Nodecode.sublime-settings"
STATUS_KEY = "nodecode_status"
OUTPUT_PANEL_NAME = "nodecode"
OUTPUT_FLUSH_MS = 50


class _RequestRegistry:
    """Thread-safe tracker for cooperative cancellation of active requests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: Optional[threading.Event] = None

    def start(self) -> threading.Event:
        event = threading.Event()
        with self._lock:
            if self._active is not None:
                self._active.set()
            self._active = event
        return event

    def finish(self, event: threading.Event) -> None:
        with self._lock:
            if self._active is event:
                self._active = None

    def cancel_active(self) -> bool:
        with self._lock:
            if self._active is None:
                return False
            self._active.set()
            return True

    def has_active(self) -> bool:
        with self._lock:
            return self._active is not None and not self._active.is_set()


_REGISTRY = _RequestRegistry()


def _load_config() -> Dict[str, Any]:
    settings = sublime.load_settings(SETTINGS_FILE)
    api_key_env = str(settings.get("api_key_env", "NODECODE_API_KEY") or "NODECODE_API_KEY")
    api_key = resolve_api_key(str(settings.get("api_key", "") or ""), api_key_env)
    return {
        "api_key": api_key,
        "api_key_env": api_key_env,
        "base_url": str(
            settings.get("base_url", "https://api.nodecode.ai/v1") or "https://api.nodecode.ai/v1"
        ),
        "model": str(settings.get("model", "nodecode-cyber-v1") or "nodecode-cyber-v1"),
        "reasoning_effort": str(settings.get("reasoning_effort", "medium") or "medium"),
        "include_thinking": bool(settings.get("include_thinking", False)),
        "stream": bool(settings.get("stream", True)),
        "temperature": settings.get("temperature", 0.2),
        "max_tokens": settings.get("max_tokens", 4096),
        "timeout_seconds": settings.get("timeout_seconds", 180),
        "max_retries": settings.get("max_retries", 2),
        "enable_prompt_cache_key": bool(settings.get("enable_prompt_cache_key", True)),
        "prompt_cache_prefix": str(settings.get("prompt_cache_prefix", "sublime") or "sublime"),
        "max_input_chars": int(settings.get("max_input_chars", 120000) or 0),
        "max_cost_per_request_usd": settings.get("max_cost_per_request_usd", None),
        "block_sensitive_files": bool(settings.get("block_sensitive_files", True)),
        "blocked_filename_patterns": list(
            settings.get("blocked_filename_patterns", list(DEFAULT_BLOCKED_PATTERNS))
            or DEFAULT_BLOCKED_PATTERNS
        ),
        "output_target": str(settings.get("output_target", "view") or "view"),
    }


def _syntax_display_name(view: sublime.View) -> Optional[str]:
    syntax = view.syntax()
    if syntax is not None and getattr(syntax, "name", None):
        return str(syntax.name)
    return None


def _read_regions(
    view: sublime.View, regions: List[sublime.Region], max_chars: int
) -> Tuple[str, bool]:
    """Join regions with blank lines, copying at most max_chars out of the buffer (0 = no limit).

    This runs on the UI thread, so the limit applies before the copy, not after it.
    """
    separator = "\n\n"
    total = sum(region.size() for region in regions) + len(separator) * (len(regions) - 1)
    if max_chars <= 0 or total <= max_chars:
        return separator.join(view.substr(region) for region in regions), False

    parts = []  # type: List[str]
    remaining = max_chars
    for region in regions:
        if parts:
            parts.append(separator[:remaining])
            remaining -= len(parts[-1])
        if remaining <= 0:
            break
        start = region.begin()
        parts.append(view.substr(sublime.Region(start, min(region.end(), start + remaining))))
        remaining -= len(parts[-1])
    return "".join(parts) + truncation_notice(total - max_chars), True


def _extract_view_context(
    view: Optional[sublime.View],
    cfg: Dict[str, Any],
    require_selection: bool = False,
) -> Tuple[Optional[str], Optional[str], Optional[str], bool, bool]:
    """Return (code, display_filename, syntax_name, is_selection, was_truncated)."""
    if view is None:
        return None, None, None, False, False

    full_path = view.file_name()
    if cfg["block_sensitive_files"] and full_path:
        matched = is_blocked_path(full_path, cfg["blocked_filename_patterns"])
        if matched:
            raise NodecodeError(
                "Blocked sending sensitive file '{}' (matched '{}'). "
                "Adjust block_sensitive_files or blocked_filename_patterns in Nodecode settings to override.".format(
                    os.path.basename(full_path),
                    matched,
                )
            )

    regions = [region for region in view.sel() if not region.empty()]
    is_selection = bool(regions)
    if not is_selection and require_selection:
        return (
            None,
            os.path.basename(full_path) if full_path else None,
            _syntax_display_name(view),
            False,
            False,
        )
    if not is_selection:
        regions = [sublime.Region(0, view.size())]

    code, was_truncated = _read_regions(view, regions, cfg["max_input_chars"])
    if not code.strip():
        return (
            None,
            os.path.basename(full_path) if full_path else None,
            _syntax_display_name(view),
            is_selection,
            False,
        )

    display_name = os.path.basename(full_path) if full_path else None
    return code, display_name, _syntax_display_name(view), is_selection, was_truncated


def _compute_cache_key(
    window: sublime.Window,
    view: Optional[sublime.View],
    cfg: Dict[str, Any],
) -> Optional[str]:
    if not cfg["enable_prompt_cache_key"]:
        return None
    folders = window.folders()
    if folders:
        scope = folders[0]
    elif view is not None and view.file_name():
        scope = view.file_name()
    else:
        scope = "scratch"
    return build_prompt_cache_key(cfg["prompt_cache_prefix"], scope, cfg["model"])


def _open_output_view(window: sublime.Window, title: str, cfg: Dict[str, Any]) -> sublime.View:
    if cfg["output_target"] == "panel":
        panel = window.create_output_panel(OUTPUT_PANEL_NAME)
        panel.set_read_only(False)
        panel.set_scratch(True)
        panel.settings().set("word_wrap", True)
        panel.assign_syntax("Packages/Markdown/Markdown.sublime-syntax")
        window.run_command("show_panel", {"panel": "output." + OUTPUT_PANEL_NAME})
        return panel

    output_view = window.new_file()
    output_view.set_name(title)
    output_view.set_scratch(True)
    output_view.settings().set("word_wrap", True)
    output_view.assign_syntax("Packages/Markdown/Markdown.sublime-syntax")
    return output_view


class _ViewAppender:
    """Append text to a view from any thread, with at most one UI callback queued at a time."""

    def __init__(self, view: sublime.View) -> None:
        self._view = view
        self._lock = threading.Lock()
        self._pending = []  # type: List[str]
        self._scheduled = False

    def append(self, text: str) -> None:
        if not text:
            return
        with self._lock:
            self._pending.append(text)
            if self._scheduled:
                return
            self._scheduled = True
        sublime.set_timeout(self._flush, OUTPUT_FLUSH_MS)

    def _flush(self) -> None:
        with self._lock:
            text = "".join(self._pending)
            self._pending = []
            self._scheduled = False
        if self._view.is_valid():
            self._view.run_command("nodecode_append_text", {"text": text})


def _set_status(window: sublime.Window, message: str) -> None:
    def _do() -> None:
        view = window.active_view()
        if view is not None and view.is_valid():
            if message:
                view.set_status(STATUS_KEY, message)
            else:
                view.erase_status(STATUS_KEY)
        if message:
            sublime.status_message(message)

    sublime.set_timeout(_do, 0)


def _require_key_or_localhost(cfg: Dict[str, Any]) -> None:
    if cfg["api_key"]:
        return
    base = cfg["base_url"].lower()
    if (
        base.startswith("http://127.0.0.1")
        or base.startswith("http://localhost")
        or base.startswith("http://[::1]")
    ):
        return
    raise NodecodeError(
        "Missing API key. Set 'api_key' in Preferences: Nodecode Settings or export {}.".format(
            cfg["api_key_env"]
        )
    )


def _run_streaming_task(
    window: sublime.Window,
    source_view: Optional[sublime.View],
    title: str,
    header_line: str,
    messages: List[Dict[str, str]],
    cfg: Dict[str, Any],
) -> None:
    try:
        _require_key_or_localhost(cfg)
        check_preflight_cost_cap(
            messages,
            cfg["max_tokens"],
            cfg["max_cost_per_request_usd"],
            cfg["model"],
        )
        client = NodecodeClient(
            api_key=cfg["api_key"],
            base_url=cfg["base_url"],
            timeout_seconds=cfg["timeout_seconds"],
            max_retries=cfg["max_retries"],
        )
    except (NodecodeError, ValueError) as exc:
        sublime.error_message("Nodecode: {}".format(redact_secrets(str(exc), (cfg["api_key"],))))
        return

    append_output = _ViewAppender(_open_output_view(window, title, cfg)).append
    append_output("# {}\n\n_{}_\n\n".format(title, header_line))
    cancel_event = _REGISTRY.start()
    cache_key = _compute_cache_key(window, source_view, cfg)

    def _worker() -> None:
        state = {"in_thinking": False, "saw_content": False}
        _set_status(window, "Nodecode: querying {}...".format(cfg["model"]))

        def _on_reasoning(chunk: str) -> None:
            if not cfg["include_thinking"]:
                return
            if not state["in_thinking"]:
                state["in_thinking"] = True
                append_output("<details>\n<summary>Reasoning</summary>\n\n")
            append_output(chunk)

        def _on_content(chunk: str) -> None:
            if state["in_thinking"]:
                state["in_thinking"] = False
                append_output("\n\n</details>\n\n")
            state["saw_content"] = True
            append_output(chunk)

        try:
            content, reasoning, usage = client.chat_completion(
                messages=messages,
                model=cfg["model"],
                reasoning_effort=cfg["reasoning_effort"],
                temperature=cfg["temperature"],
                max_tokens=cfg["max_tokens"],
                prompt_cache_key=cache_key,
                stream=cfg["stream"],
                on_content=_on_content,
                on_reasoning=_on_reasoning,
                cancel_event=cancel_event,
            )
            if state["in_thinking"]:
                append_output("\n\n</details>\n\n")
            if not content and reasoning:
                append_output(
                    "_[Model spent max_tokens on reasoning before emitting final text; "
                    "increase max_tokens or lower reasoning_effort.]_\n",
                )
            summary = format_usage_summary(usage, cfg["model"])
            if summary:
                append_output("\n\n---\n`{}`\n".format(summary))
                _set_status(window, "Nodecode: done ({})".format(summary))
            else:
                _set_status(window, "Nodecode: done")
        except RequestCancelledError:
            append_output("\n\n_[Request cancelled]_\n")
            _set_status(window, "Nodecode: cancelled")
        except NodecodeError as exc:
            msg = redact_secrets(str(exc), (cfg["api_key"],))
            append_output("\n\n**Error:** {}\n".format(msg))
            _set_status(window, "Nodecode: error")
        except Exception as exc:
            msg = redact_secrets(str(exc), (cfg["api_key"],))
            append_output("\n\n**Unexpected error:** {}\n".format(msg))
            _set_status(window, "Nodecode: error")
        finally:
            _REGISTRY.finish(cancel_event)

    threading.Thread(target=_worker, daemon=True).start()


class NodecodeAppendTextCommand(sublime_plugin.TextCommand):
    """Append streamed text to an output view or panel."""

    def run(self, edit: sublime.Edit, text: str = "") -> None:
        if not text:
            return
        was_read_only = self.view.is_read_only()
        if was_read_only:
            self.view.set_read_only(False)
        self.view.insert(edit, self.view.size(), text)
        if was_read_only:
            self.view.set_read_only(True)


class NodecodeReplaceRegionCommand(sublime_plugin.TextCommand):
    """Replace a single region atomically so Undo restores the original text."""

    def run(self, edit: sublime.Edit, start: int = 0, end: int = 0, text: str = "") -> None:
        region = sublime.Region(int(start), int(end))
        self.view.replace(edit, region, text)


class NodecodeAskCommand(sublime_plugin.WindowCommand):
    """Prompt for a question and send it with active selection or file context."""

    def run(self) -> None:
        cfg = _load_config()
        view = self.window.active_view()
        try:
            code, filename, syntax_name, is_selection, was_truncated = _extract_view_context(
                view, cfg, require_selection=False
            )
        except NodecodeError as exc:
            sublime.error_message("Nodecode: {}".format(exc))
            return

        scope_label = "selection" if is_selection else (filename or "buffer")
        prompt_caption = "Nodecode Ask ({}):".format(scope_label) if code else "Nodecode Ask:"

        def _on_done(question: str) -> None:
            question = (question or "").strip()
            if not question:
                return
            messages = build_ask_messages(
                question=question,
                code=code,
                filename=filename,
                syntax_name=syntax_name,
                is_selection=is_selection,
            )
            header = "Model: {} | Scope: {}{}".format(
                cfg["model"],
                scope_label if code else "no buffer context",
                " (truncated)" if was_truncated else "",
            )
            _run_streaming_task(
                window=self.window,
                source_view=view,
                title="Nodecode Answer",
                header_line=header,
                messages=messages,
                cfg=cfg,
            )

        self.window.show_input_panel(prompt_caption, "", _on_done, None, None)


class NodecodeSecurityAuditCommand(sublime_plugin.WindowCommand):
    """Run an authorized security and code audit on the active selection or file."""

    def run(self) -> None:
        cfg = _load_config()
        view = self.window.active_view()
        try:
            code, filename, syntax_name, is_selection, was_truncated = _extract_view_context(
                view, cfg, require_selection=False
            )
        except NodecodeError as exc:
            sublime.error_message("Nodecode: {}".format(exc))
            return

        if not code:
            sublime.status_message("Nodecode: active view is empty.")
            return

        messages = build_security_audit_messages(
            code=code,
            filename=filename,
            syntax_name=syntax_name,
            is_selection=is_selection,
        )
        scope = "selection" if is_selection else (filename or "active buffer")
        header = "Model: {} | Target: {}{}".format(
            cfg["model"],
            scope,
            " (truncated)" if was_truncated else "",
        )
        _run_streaming_task(
            window=self.window,
            source_view=view,
            title="Nodecode Security Audit",
            header_line=header,
            messages=messages,
            cfg=cfg,
        )


class NodecodeExplainSelectionCommand(sublime_plugin.TextCommand):
    """Explain the active selection (or current file if nothing is selected)."""

    def run(self, edit: sublime.Edit) -> None:
        window = self.view.window()
        if window is None:
            return
        cfg = _load_config()
        try:
            code, filename, syntax_name, is_selection, was_truncated = _extract_view_context(
                self.view, cfg, require_selection=False
            )
        except NodecodeError as exc:
            sublime.error_message("Nodecode: {}".format(exc))
            return

        if not code:
            sublime.status_message("Nodecode: active view is empty.")
            return

        messages = build_explain_messages(
            code=code,
            filename=filename,
            syntax_name=syntax_name,
            is_selection=is_selection,
        )
        scope = "selection" if is_selection else (filename or "active buffer")
        header = "Model: {} | Scope: {}{}".format(
            cfg["model"],
            scope,
            " (truncated)" if was_truncated else "",
        )
        _run_streaming_task(
            window=window,
            source_view=self.view,
            title="Nodecode Explanation",
            header_line=header,
            messages=messages,
            cfg=cfg,
        )


class NodecodeEditSelectionCommand(sublime_plugin.TextCommand):
    """Rewrite the selected region in place according to an instruction."""

    def is_enabled(self) -> bool:
        return any(not region.empty() for region in self.view.sel())

    def run(self, edit: sublime.Edit) -> None:
        window = self.view.window()
        if window is None:
            return
        non_empty = [region for region in self.view.sel() if not region.empty()]
        if not non_empty:
            sublime.status_message("Nodecode: select code to edit first.")
            return
        target_region = non_empty[0]
        cfg = _load_config()

        full_path = self.view.file_name()
        if cfg["block_sensitive_files"] and full_path:
            matched = is_blocked_path(full_path, cfg["blocked_filename_patterns"])
            if matched:
                sublime.error_message(
                    "Nodecode: blocked sending sensitive file '{}' (matched '{}').".format(
                        os.path.basename(full_path),
                        matched,
                    )
                )
                return

        limit = cfg["max_input_chars"]
        if 0 < limit < target_region.size():
            sublime.error_message(
                "Nodecode: the selection has {} characters, more than max_input_chars ({}). "
                "Select less, or raise the limit in Nodecode settings.".format(
                    target_region.size(), limit
                )
            )
            return

        original_text = self.view.substr(target_region)
        filename = os.path.basename(full_path) if full_path else None
        syntax_name = _syntax_display_name(self.view)

        def _on_done(instruction: str) -> None:
            instruction = (instruction or "").strip()
            if not instruction:
                return
            try:
                _require_key_or_localhost(cfg)
                messages = build_edit_messages(
                    instruction=instruction,
                    code=original_text,
                    filename=filename,
                    syntax_name=syntax_name,
                )
                check_preflight_cost_cap(
                    messages,
                    cfg["max_tokens"],
                    cfg["max_cost_per_request_usd"],
                    cfg["model"],
                )
                client = NodecodeClient(
                    api_key=cfg["api_key"],
                    base_url=cfg["base_url"],
                    timeout_seconds=cfg["timeout_seconds"],
                    max_retries=cfg["max_retries"],
                )
            except (NodecodeError, ValueError) as exc:
                sublime.error_message(
                    "Nodecode: {}".format(redact_secrets(str(exc), (cfg["api_key"],)))
                )
                return

            cancel_event = _REGISTRY.start()
            cache_key = _compute_cache_key(window, self.view, cfg)
            start_pos = target_region.begin()
            end_pos = target_region.end()

            def _worker() -> None:
                _set_status(window, "Nodecode: editing selection with {}...".format(cfg["model"]))
                try:
                    content, _, usage = client.chat_completion(
                        messages=messages,
                        model=cfg["model"],
                        reasoning_effort=cfg["reasoning_effort"],
                        temperature=cfg["temperature"],
                        max_tokens=cfg["max_tokens"],
                        prompt_cache_key=cache_key,
                        stream=False,
                        cancel_event=cancel_event,
                    )
                    replacement = extract_code_replacement(content)
                    if not replacement:
                        _set_status(window, "Nodecode: model returned empty edit.")
                        return

                    def _apply() -> None:
                        if not self.view.is_valid():
                            return
                        current = self.view.substr(sublime.Region(start_pos, end_pos))
                        if current != original_text:
                            sublime.error_message(
                                "Nodecode: buffer changed while editing; replacement was skipped to avoid data loss."
                            )
                            return
                        self.view.run_command(
                            "nodecode_replace_region",
                            {"start": start_pos, "end": end_pos, "text": replacement},
                        )

                    sublime.set_timeout(_apply, 0)
                    summary = format_usage_summary(usage, cfg["model"])
                    _set_status(
                        window,
                        "Nodecode: edit applied ({})".format(summary)
                        if summary
                        else "Nodecode: edit applied",
                    )
                except RequestCancelledError:
                    _set_status(window, "Nodecode: edit cancelled")
                except NodecodeError as exc:
                    msg = redact_secrets(str(exc), (cfg["api_key"],))
                    sublime.set_timeout(lambda: sublime.error_message("Nodecode: {}".format(msg)), 0)
                    _set_status(window, "Nodecode: edit failed")
                finally:
                    _REGISTRY.finish(cancel_event)

            threading.Thread(target=_worker, daemon=True).start()

        window.show_input_panel("Nodecode Edit Selection:", "", _on_done, None, None)


class NodecodeCancelCommand(sublime_plugin.WindowCommand):
    """Cancel any in-flight Nodecode API request."""

    def is_enabled(self) -> bool:
        return _REGISTRY.has_active()

    def run(self) -> None:
        if _REGISTRY.cancel_active():
            _set_status(self.window, "Nodecode: cancelling request...")
        else:
            sublime.status_message("Nodecode: no active request.")


class NodecodeCheckConnectionCommand(sublime_plugin.WindowCommand):
    """Test connectivity against /models (and /usage when available)."""

    def run(self) -> None:
        cfg = _load_config()
        try:
            _require_key_or_localhost(cfg)
            client = NodecodeClient(
                api_key=cfg["api_key"],
                base_url=cfg["base_url"],
                timeout_seconds=min(30.0, float(cfg["timeout_seconds"])),
                max_retries=1,
            )
        except (NodecodeError, ValueError) as exc:
            sublime.error_message(
                "Nodecode: {}".format(redact_secrets(str(exc), (cfg["api_key"],)))
            )
            return

        cancel_event = _REGISTRY.start()

        def _worker() -> None:
            _set_status(window=self.window, message="Nodecode: checking API connection...")
            try:
                models = client.list_models(cancel_event=cancel_event)
                usage = client.get_usage(cancel_event=cancel_event)
                lines = [
                    "# Nodecode Connection Check",
                    "",
                    "- **Base URL:** `{}`".format(cfg["base_url"]),
                    "- **Configured model:** `{}`".format(cfg["model"]),
                    "- **Available models ({}):** {}".format(
                        len(models),
                        ", ".join("`{}`".format(m) for m in models[:12])
                        if models
                        else "_none returned_",
                    ),
                ]
                if isinstance(usage, dict):
                    plan = usage.get("plan")
                    if plan:
                        lines.append("- **Plan:** `{}`".format(plan))
                    balances = usage.get("balance")
                    if isinstance(balances, list) and balances:
                        formatted = ", ".join(
                            "{} {}".format(b.get("amount", b.get("balance", "")), b.get("currency", ""))
                            .strip()
                            for b in balances
                            if isinstance(b, dict)
                        )
                        if formatted:
                            lines.append("- **Balance:** `{}`".format(formatted))
                    elif usage.get("balance_usd") is not None:
                        lines.append("- **Balance:** `${}`".format(usage["balance_usd"]))
                body_text = "\n".join(lines) + "\n"

                def _show_report() -> None:
                    output_view = _open_output_view(self.window, "Nodecode Connection", cfg)
                    output_view.run_command("nodecode_append_text", {"text": body_text})

                sublime.set_timeout(_show_report, 0)
                _set_status(self.window, "Nodecode: connected ({} models)".format(len(models)))
            except RequestCancelledError:
                _set_status(self.window, "Nodecode: connection check cancelled")
            except NodecodeError as exc:
                msg = redact_secrets(str(exc), (cfg["api_key"],))
                sublime.set_timeout(
                    lambda: sublime.error_message("Nodecode connection failed: {}".format(msg)),
                    0,
                )
                _set_status(self.window, "Nodecode: connection failed")
            finally:
                _REGISTRY.finish(cancel_event)

        threading.Thread(target=_worker, daemon=True).start()
