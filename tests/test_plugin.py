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


if __name__ == "__main__":
    unittest.main()
