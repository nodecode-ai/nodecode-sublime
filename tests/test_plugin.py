"""Plugin-level command tests using lightweight Sublime Text 4 stubs."""

import importlib.util
import pathlib
import sys
import types
import unittest
from unittest import mock


def _load_plugin_module():
    """Load root nodecode.py under synthetic package with fake sublime modules."""
    root = pathlib.Path(__file__).resolve().parent.parent

    class FakeRegion:
        def __init__(self, a, b):
            self._a = a
            self._b = b

        def begin(self):
            return min(self._a, self._b)

        def end(self):
            return max(self._a, self._b)

        def empty(self):
            return self._a == self._b

        def size(self):
            return self.end() - self.begin()

    class FakeSettings:
        def __init__(self, data=None):
            self._data = dict(data or {})

        def get(self, key, default=None):
            return self._data.get(key, default)

        def set(self, key, val):
            self._data[key] = val

    class FakeView:
        def __init__(self, text="", file_name=None, sel=None, window=None):
            self._text = text
            self._file_name = file_name
            self._sel = sel if sel is not None else [FakeRegion(0, 0)]
            self._window = window
            self._read_only = False
            self._settings = FakeSettings()
            self._status = {}
            self.name = ""

        def file_name(self):
            return self._file_name

        def sel(self):
            return self._sel

        def size(self):
            return len(self._text)

        def substr(self, region):
            return self._text[region.begin() : region.end()]

        def syntax(self):
            return types.SimpleNamespace(name="Python")

        def window(self):
            return self._window

        def set_name(self, name):
            self.name = name

        def set_scratch(self, flag):
            self._scratch = flag

        def set_read_only(self, flag):
            self._read_only = flag

        def is_read_only(self):
            return self._read_only

        def settings(self):
            return self._settings

        def assign_syntax(self, s):
            self._syntax = s

        def is_valid(self):
            return True

        def set_status(self, k, v):
            self._status[k] = v

        def erase_status(self, k):
            self._status.pop(k, None)

        def insert(self, edit, pos, text):
            self._text = self._text[:pos] + text + self._text[pos:]

        def replace(self, edit, region, text):
            self._text = self._text[: region.begin()] + text + self._text[region.end() :]

        def run_command(self, cmd, args=None):
            args = args or {}
            if cmd == "nodecode_append_text":
                self.insert(None, self.size(), args.get("text", ""))
            elif cmd == "nodecode_replace_region":
                self.replace(
                    None,
                    FakeRegion(args["start"], args["end"]),
                    args.get("text", ""),
                )

    class FakeWindow:
        def __init__(self, active=None, folders=None):
            self._active = active
            self._folders = folders or []
            self.created_views = []
            self.input_callback = None

        def active_view(self):
            return self._active

        def folders(self):
            return self._folders

        def new_file(self):
            v = FakeView(window=self)
            self.created_views.append(v)
            return v

        def create_output_panel(self, name):
            v = FakeView(window=self)
            self.created_views.append(v)
            return v

        def run_command(self, cmd, args=None):
            pass

        def show_input_panel(self, caption, initial, on_done, on_change, on_cancel):
            self.input_callback = on_done

    sublime_mod = types.ModuleType("sublime")
    sublime_mod.Region = FakeRegion
    sublime_mod.View = FakeView
    sublime_mod.Window = FakeWindow
    sublime_mod.Edit = object
    sublime_mod._settings = FakeSettings({"api_key": "nc_unit_test_key_12345", "stream": False})
    sublime_mod.errors = []
    sublime_mod.statuses = []
    sublime_mod.load_settings = lambda name: sublime_mod._settings
    sublime_mod.error_message = lambda msg: sublime_mod.errors.append(msg)
    sublime_mod.status_message = lambda msg: sublime_mod.statuses.append(msg)
    sublime_mod.set_timeout = lambda fn, delay=0: fn()

    sublime_plugin_mod = types.ModuleType("sublime_plugin")

    class WindowCommand:
        def __init__(self, window):
            self.window = window

    class TextCommand:
        def __init__(self, view):
            self.view = view

    sublime_plugin_mod.WindowCommand = WindowCommand
    sublime_plugin_mod.TextCommand = TextCommand

    pkg_name = "_nodecode_test_pkg"
    pkg_mod = types.ModuleType(pkg_name)
    pkg_mod.__path__ = [str(root)]

    with mock.patch.dict(
        sys.modules,
        {
            "sublime": sublime_mod,
            "sublime_plugin": sublime_plugin_mod,
            pkg_name: pkg_mod,
        },
    ):
        # Load subpackage modules under synthetic root
        for sub in ("nodecode_lib", "nodecode_lib.guards", "nodecode_lib.prompts", "nodecode_lib.client"):
            sub_path = (
                root / "nodecode_lib" / "__init__.py"
                if sub == "nodecode_lib"
                else root / (sub.replace(".", "/") + ".py")
            )
            spec = importlib.util.spec_from_file_location(f"{pkg_name}.{sub}", str(sub_path))
            mod = importlib.util.module_from_spec(spec)
            if sub == "nodecode_lib":
                mod.__path__ = [str(root / "nodecode_lib")]
            sys.modules[f"{pkg_name}.{sub}"] = mod
            spec.loader.exec_module(mod)

        spec = importlib.util.spec_from_file_location(f"{pkg_name}.nodecode", str(root / "nodecode.py"))
        plugin_mod = importlib.util.module_from_spec(spec)
        sys.modules[f"{pkg_name}.nodecode"] = plugin_mod
        spec.loader.exec_module(plugin_mod)
        return plugin_mod, sublime_mod, FakeView, FakeWindow, FakeRegion


class TestPluginCommands(unittest.TestCase):
    def test_sensitive_file_blocked_in_security_audit(self) -> None:
        plugin_mod, sublime_mod, FakeView, FakeWindow, _ = _load_plugin_module()
        view = FakeView(text="API_KEY=secret", file_name="/repo/.env.production")
        win = FakeWindow(active=view)
        cmd = plugin_mod.NodecodeSecurityAuditCommand(win)
        cmd.run()
        self.assertEqual(len(win.created_views), 0)
        self.assertTrue(any("Blocked sending sensitive file" in e for e in sublime_mod.errors))

    def test_edit_selection_enabled_and_atomic_replace(self) -> None:
        plugin_mod, sublime_mod, FakeView, FakeWindow, FakeRegion = _load_plugin_module()
        win = FakeWindow()
        view = FakeView(text="def f(x): return x", file_name="/repo/app.py", sel=[FakeRegion(0, 18)], window=win)
        win._active = view
        cmd = plugin_mod.NodecodeEditSelectionCommand(view)
        self.assertTrue(cmd.is_enabled())

        # Run edit with synchronous thread mock + stubbed client
        class _SyncThread:
            def __init__(self, target, daemon=True):
                self._target = target

            def start(self):
                self._target()

        with mock.patch.object(plugin_mod.threading, "Thread", _SyncThread), mock.patch.object(
            plugin_mod.NodecodeClient,
            "chat_completion",
            return_value=("```python\ndef f(x: int) -> int:\n    return x\n```", "", {"prompt_tokens": 10, "completion_tokens": 12}),
        ):
            cmd.run(None)
            self.assertIsNotNone(win.input_callback)
            win.input_callback("Add type annotations")
        self.assertEqual(view._text, "def f(x: int) -> int:\n    return x")

    def test_edit_selection_skips_when_buffer_modified_midflight(self) -> None:
        plugin_mod, sublime_mod, FakeView, FakeWindow, FakeRegion = _load_plugin_module()
        win = FakeWindow()
        view = FakeView(text="x = 1", file_name="/repo/a.py", sel=[FakeRegion(0, 5)], window=win)
        win._active = view
        cmd = plugin_mod.NodecodeEditSelectionCommand(view)

        class _SyncThread:
            def __init__(self, target, daemon=True):
                self._target = target

            def start(self):
                self._target()

        def _mutating_completion(*args, **kwargs):
            view._text = "x = 2"
            return ("x = 99", "", None)

        with mock.patch.object(plugin_mod.threading, "Thread", _SyncThread), mock.patch.object(
            plugin_mod.NodecodeClient,
            "chat_completion",
            side_effect=_mutating_completion,
        ):
            cmd.run(None)
            win.input_callback("Change to 99")
        self.assertEqual(view._text, "x = 2")
        self.assertTrue(any("buffer changed" in e for e in sublime_mod.errors))

    def _counting_view(self, FakeView, **kwargs):
        copied = []

        class CountingView(FakeView):
            def substr(self, region):
                copied.append(region.size())
                return super().substr(region)

        return CountingView(**kwargs), copied

    def test_large_buffer_is_cut_before_it_is_copied(self) -> None:
        plugin_mod, _, FakeView, _, _ = _load_plugin_module()
        text = "0123456789" * 5000
        view, copied = self._counting_view(FakeView, text=text, file_name="/repo/big.py")
        cfg = dict(plugin_mod._load_config(), max_input_chars=1000)
        code, _, _, is_selection, truncated = plugin_mod._extract_view_context(view, cfg)
        self.assertEqual(code, text[:1000] + "\n\n[... truncated 49000 characters by max_input_chars ...]")
        self.assertEqual((is_selection, truncated), (False, True))
        self.assertEqual(sum(copied), 1000)

    def test_selections_share_the_limit(self) -> None:
        plugin_mod, _, FakeView, _, FakeRegion = _load_plugin_module()
        text = "0123456789" * 500
        spans = [(0, 600), (1000, 1600), (2000, 2600)]
        joined = "\n\n".join(text[a:b] for a, b in spans)
        # 601 and 602 end inside and right after the first separator.
        for limit in (1, 600, 601, 602, 1000, len(joined) - 1):
            view, copied = self._counting_view(FakeView, text=text, sel=[FakeRegion(a, b) for a, b in spans])
            cfg = dict(plugin_mod._load_config(), max_input_chars=limit)
            code, _, _, is_selection, truncated = plugin_mod._extract_view_context(view, cfg)
            notice = "\n\n[... truncated {} characters by max_input_chars ...]".format(len(joined) - limit)
            self.assertEqual(code, joined[:limit] + notice)
            self.assertEqual((is_selection, truncated), (True, True))
            self.assertLessEqual(sum(copied), limit)
        for limit in (0, len(joined)):
            view, _ = self._counting_view(FakeView, text=text, sel=[FakeRegion(a, b) for a, b in spans])
            cfg = dict(plugin_mod._load_config(), max_input_chars=limit)
            code, _, _, _, truncated = plugin_mod._extract_view_context(view, cfg)
            self.assertEqual((code, truncated), (joined, False))

    def test_edit_refuses_a_selection_over_the_limit_without_copying_it(self) -> None:
        plugin_mod, sublime_mod, FakeView, FakeWindow, FakeRegion = _load_plugin_module()
        sublime_mod._settings.set("max_input_chars", 100)
        win = FakeWindow()
        view, copied = self._counting_view(
            FakeView, text="x" * 500, file_name="/repo/a.py", sel=[FakeRegion(0, 101)], window=win
        )
        plugin_mod.NodecodeEditSelectionCommand(view).run(None)
        self.assertEqual(copied, [])
        self.assertIsNone(win.input_callback)
        self.assertTrue(any("more than max_input_chars (100)" in e for e in sublime_mod.errors))

    def test_streamed_chunks_share_one_ui_callback(self) -> None:
        plugin_mod, sublime_mod, FakeView, _, _ = _load_plugin_module()
        queued = []
        sublime_mod.set_timeout = lambda fn, delay=0: queued.append(fn)
        view = FakeView()
        append = plugin_mod._ViewAppender(view).append
        chunks = ["chunk {}\n".format(i) for i in range(5000)]
        for chunk in chunks:
            append(chunk)
        self.assertEqual(len(queued), 1)
        queued.pop()()
        self.assertEqual(view._text, "".join(chunks))
        append("tail")
        self.assertEqual(len(queued), 1)
        queued.pop()()
        self.assertEqual(view._text, "".join(chunks) + "tail")


if __name__ == "__main__":
    unittest.main()
