"""WebView2 host hints, on synthetic processes. Only the Windows reader test looks at a real one: itself."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

import psutil
from textual.widgets import DataTable, Static

from gputaskman.app import GpuTaskManager, process_label
from gputaskman.collector import Collector
from gputaskman.dxgi import Adapter
from gputaskman.pdh import AdapterGpu, ProcGpu
from gputaskman.procinfo import ProcDetail, ProcInspector
from gputaskman.report import to_dict, to_text
from gputaskman.webview import (MAX_PARENT_LINKS, NOT_HOSTS, ProcessLink, WebViewHost, host_argument,
                                read_process_link, resolve_webview_host)

GiB = 1 << 30
MiB = 1 << 20
RUNTIME = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\143.0\msedgewebview2.exe"
SAMPLED = {4100: 412 * MiB, 4200: 154 * MiB, 4300: 86 * MiB}


def webview(pid, *args, created=100.0, exe=RUNTIME):
    return ProcDetail(pid, exe.rsplit("\\", 1)[-1], exe=exe, cmdline=[exe, *args], create_time=created)


def details():
    return {
        4100: webview(4100, "--type=gpu-process", "--webview-exe-name=WhatsApp.exe", "--webview-exe-version=2.3000.1"),
        4200: webview(4200, "--type=gpu-process"),
        4300: webview(4300, "--type=gpu-process"),
    }


def links():
    return {
        4200: ProcessLink("msedgewebview2.exe", 100.0, 4210),
        4210: ProcessLink("msedgewebview2.exe", 90.0, 4220),
        4220: ProcessLink("SearchHost.exe", 80.0, 900),
        4300: ProcessLink("msedgewebview2.exe", 100.0, 4310),
    }


def collector(processes, sizes=None):
    sizes = SAMPLED if sizes is None else sizes
    c = Collector.__new__(Collector)
    c.adapter = Adapter(1, "NVIDIA Test", 0x10DE, 16 * GiB, 0, False)
    c.adapters = [c.adapter]
    c.gpu_index, c.scan_budget, c.host, c.host_status = 0, None, None, ""
    c.nvml = Mock(ok=False)
    c.counters = Mock(host_procs={})
    c.counters.sample.side_effect = lambda: (
        {1: {pid: ProcGpu(dedicated=size, shared=0) for pid, size in sizes.items()}},
        {1: AdapterGpu(dedicated=sum(sizes.values()), shared=0)})
    c.inspector = ProcInspector()
    c.inspector._cache = dict(processes)
    c.inspector._ports_time = float("inf")
    c.inspector.needs_scan = Mock(return_value=False)
    c.prober = Mock()
    return c


def sample(c, chain):
    with ExitStack() as stack:
        stack.enter_context(patch("gputaskman.collector.BACKEND", "wddm"))
        stack.enter_context(patch("gputaskman.procinfo._create_time",
                                  side_effect=lambda pid: c.inspector._cache[pid].create_time))
        reads = stack.enter_context(patch("gputaskman.collector.read_process_link", side_effect=chain.get))
        return c.sample(), [call.args[0] for call in reads.call_args_list]


class HostArgumentTests(unittest.TestCase):
    def test_genuine_token_names_the_host(self):
        for value in ("WhatsApp.exe", "My Notes App.exe", "SEARCHHOST.EXE", "[bold red]x.exe", "Büro.exe"):
            with self.subTest(value=value):
                flag, version = f"--webview-exe-name={value}", "--webview-exe-version=10.0.1"
                self.assertEqual(host_argument([RUNTIME, "--type=gpu-process", flag, version]), value)
                self.assertEqual(host_argument([RUNTIME, version, flag]), value)

    def test_absent_flag_is_not_an_unusable_one(self):
        flag = "--webview-exe-name=Fake.exe"
        for args in ([], ["--type=gpu-process"], [f"--user-data-dir=C:\\x {flag}"], [f"--note={flag}"],
                     ["--webview-exe-name-extra=Fake.exe"], ["--webview-exe-version=1.0"], [f" {flag}"],
                     ["--", flag], ["--api-key", flag], ["--api_key", flag], [f"--api-key={flag}"]):
            with self.subTest(args=args):
                self.assertIsNone(host_argument([RUNTIME, *args]))
        self.assertIsNone(host_argument([flag]))

    def test_unusable_or_conflicting_values_are_rejected(self):
        for value in ("", " ", ".exe", "WhatsApp", "WhatsApp.exe ", " WhatsApp.exe", "C:\\Apps\\WhatsApp.exe",
                      "../WhatsApp.exe", "C:WhatsApp.exe", "Whats\nApp.exe", "Whats\x1b[31mApp.exe", "\u202eexe.exe",
                      "What?.exe", "msedgewebview2.exe", "MSEdgeWebView2.EXE", "a" * 252 + ".exe"):
            with self.subTest(value=value):
                self.assertEqual(host_argument([RUNTIME, f"--webview-exe-name={value}"]), "")
        self.assertEqual(host_argument([RUNTIME, "--webview-exe-name", "WhatsApp.exe"]), "")
        self.assertEqual(host_argument([RUNTIME, "--webview-exe-name=A.exe", "--webview-exe-name=B.exe"]), "")
        self.assertEqual(host_argument([RUNTIME, "--webview-exe-name=A.exe", "--webview-exe-name="]), "")
        self.assertEqual(host_argument([RUNTIME, "--webview-exe-name=A.exe", "--webview-exe-name=a.EXE"]), "A.exe")


class ResolverTests(unittest.TestCase):
    def resolve(self, d, chain=None):
        reads = Mock(side_effect=(chain or {}).get)
        return resolve_webview_host(d, reads), [call.args[0] for call in reads.call_args_list]

    def test_only_the_actual_runtime_executable_is_eligible(self):
        flag = "--webview-exe-name=WhatsApp.exe"
        self.assertEqual(self.resolve(webview(1, flag, exe=r"C:\x\MSEdgeWebView2.EXE")),
                         (WebViewHost("WhatsApp.exe", "argument"), []))
        for exe in ("", r"C:\x\msedge.exe", r"C:\x\chrome.exe", r"C:\x\Teams.exe", r"C:\x\msedgewebview2.exe.exe",
                    r"C:\x\notmsedgewebview2.exe", r"C:\msedgewebview2.exe\other.exe"):
            with self.subTest(exe=exe):
                self.assertEqual(self.resolve(webview(4200, flag, exe=exe), links()), (None, []))

    def test_argument_never_needs_the_parent_chain(self):
        usable = webview(4200, "--webview-exe-name=WhatsApp.exe")
        conflicting = webview(4200, "--webview-exe-name=A.exe", "--webview-exe-name=B.exe")
        self.assertEqual(self.resolve(usable), (WebViewHost("WhatsApp.exe", "argument"), []))
        self.assertEqual(self.resolve(conflicting, links()), (None, []))

    def test_first_other_ancestor_is_the_host(self):
        self.assertEqual(self.resolve(details()[4200], links()),
                         (WebViewHost("SearchHost.exe", "ancestor"), [4200, 4210, 4220]))

    def test_unread_arguments_or_start_time_give_no_hint(self):
        d = details()[4200]
        self.assertEqual(self.resolve(dataclasses.replace(d, cmdline=[]), links()), (None, []))
        self.assertEqual(self.resolve(dataclasses.replace(d, create_time=0.0), links()), (None, []))
        flagged = dataclasses.replace(details()[4100], create_time=0.0)
        self.assertEqual(self.resolve(flagged), (None, []))

    def test_broker_shell_or_system_ancestor_ends_the_search(self):
        for name in sorted(NOT_HOSTS) + ["Explorer.EXE", "System", "", "MemCompression", "bad\x07.exe"]:
            with self.subTest(name=name):
                chain = links() | {4220: ProcessLink(name, 80.0, 900), 900: ProcessLink("WhatsApp.exe", 70.0, 800)}
                self.assertEqual(self.resolve(details()[4200], chain), (None, [4200, 4210, 4220]))

    def test_untrustworthy_links_give_no_hint(self):
        base = links()
        cases = {
            "own process gone": {4200: None},
            "own PID reused": {4200: ProcessLink("msedgewebview2.exe", 100.5, 4210)},
            "own image changed": {4200: ProcessLink("other.exe", 100.0, 4210)},
            "parent exited or denied": {4210: None},
            "host exited or denied": {4220: None},
            "parent newer than child": {4210: ProcessLink("msedgewebview2.exe", 100.1, 4220)},
            "host newer than parent": {4220: ProcessLink("SearchHost.exe", 95.0, 900)},
            "parent start unknown": {4210: ProcessLink("msedgewebview2.exe", 0.0, 4220)},
            "self reference": {4200: ProcessLink("msedgewebview2.exe", 100.0, 4200)},
            "cycle": {4210: ProcessLink("msedgewebview2.exe", 90.0, 4200)},
            "no parent": {4210: ProcessLink("msedgewebview2.exe", 90.0, 0)},
            "system parent": {4210: ProcessLink("msedgewebview2.exe", 90.0, 4)},
        }
        for name, change in cases.items():
            with self.subTest(name):
                host, reads = self.resolve(details()[4200], base | change)
                self.assertIsNone(host)
                self.assertEqual(len(reads), len(set(reads)))

    def test_parent_links_are_capped(self):
        def chain(runtimes):
            found = {4200 + i: ProcessLink("msedgewebview2.exe", 100.0 - i, 4201 + i) for i in range(runtimes)}
            return found | {4200 + runtimes: ProcessLink("SearchHost.exe", 50.0, 900)}

        host, reads = self.resolve(details()[4200], chain(MAX_PARENT_LINKS))
        self.assertEqual((host, len(reads)), (WebViewHost("SearchHost.exe", "ancestor"), 5))
        host, reads = self.resolve(details()[4200], chain(MAX_PARENT_LINKS + 1))
        self.assertEqual((host, len(reads)), (None, 5))


class CollectionTests(unittest.TestCase):
    def test_hints_sit_beside_unchanged_rows_and_exports(self):
        c = collector(details())
        snap, reads = sample(c, links())
        with patch("gputaskman.collector.resolve_webview_host", return_value=None):
            plain, _ = sample(c, links())
        plain.taken = snap.taken
        self.assertEqual({r.pid: r.webview_host for r in snap.procs}, {
            4100: WebViewHost("WhatsApp.exe", "argument"), 4200: WebViewHost("SearchHost.exe", "ancestor"), 4300: None})
        self.assertEqual({(r.name, r.kind) for r in snap.procs}, {("msedgewebview2.exe", "browser")})
        self.assertEqual({r.pid: r.gpu.dedicated for r in snap.procs}, SAMPLED)
        self.assertEqual(snap.attributed, sum(SAMPLED.values()))
        self.assertNotIn(4100, reads)
        self.assertEqual(to_text(snap), to_text(plain))
        self.assertEqual(json.dumps(to_dict(snap)), json.dumps(to_dict(plain)))

    def test_siblings_share_one_lookup_per_sample_and_nothing_is_kept(self):
        processes = {pid: webview(pid, "--type=renderer") for pid in (4200, 4201)}
        chain = links() | {4201: ProcessLink("msedgewebview2.exe", 100.0, 4210)}
        c = collector(processes, dict.fromkeys(processes, 64 * MiB))
        snap, reads = sample(c, chain)
        self.assertEqual([r.webview_host.name for r in snap.procs], ["SearchHost.exe"] * 2)
        self.assertEqual(sorted(reads), [4200, 4201, 4210, 4220])
        snap, reads = sample(c, {})
        self.assertEqual([r.webview_host for r in snap.procs], [None, None])
        self.assertEqual(sorted(reads), [4200, 4201])

    def test_reused_pid_never_keeps_the_old_hint(self):
        c = collector(details())
        self.assertEqual(sample(c, links())[0].procs[0].webview_host.name, "WhatsApp.exe")
        with patch("gputaskman.collector.BACKEND", "wddm"), \
                patch("gputaskman.collector.read_process_link", return_value=None), \
                patch("gputaskman.procinfo._create_time", return_value=200.0), \
                patch.object(ProcInspector, "_new", side_effect=lambda pid: webview(pid, created=200.0)):
            snap = c.sample()
        self.assertEqual([r.webview_host for r in snap.procs], [None] * 3)

    def test_only_native_windows_rows_are_considered(self):
        for backend in ("nvml", "wsl", "metal"):
            with self.subTest(backend=backend):
                c = collector(details())
                c.counters.device, c.counters.status = None, ""
                c.counters.process_memory_available = c.counters.process_available = True
                c.counters.hidden_unmeasured = False
                with patch("gputaskman.collector.BACKEND", backend), \
                        patch("gputaskman.procinfo._create_time", return_value=100.0), \
                        patch("gputaskman.collector.read_process_link") as reads:
                    snap = c.sample()
                self.assertEqual([r.webview_host for r in snap.procs], [None] * 3)
                reads.assert_not_called()


class FakeWindows:
    """The five calls the reader makes, for a process started at Unix time 100. Not real Windows behaviour."""

    def __init__(self, handle=7, status=0, exit_status=0x103, pid=4210, times=1, path=RUNTIME):
        self.handle, self.status, self.exit_status, self.pid = handle, status, exit_status, pid
        self.times, self.path, self.closed = times, path, []

    def OpenProcess(self, access, inherit, pid):
        self.access = access
        return self.handle

    def CloseHandle(self, handle):
        self.closed.append(handle)

    def NtQueryInformationProcess(self, handle, kind, info, size, needed):
        info._obj.exit_status, info._obj.pid, info._obj.parent = self.exit_status, self.pid, 4220
        return self.status

    def GetProcessTimes(self, handle, created, *others):
        ticks = 116444736000000000 + 100 * 10_000_000
        created._obj.dwHighDateTime, created._obj.dwLowDateTime = ticks >> 32, ticks & 0xffffffff
        return self.times

    def QueryFullProcessImageNameW(self, handle, flags, path, size):
        path.value = self.path or ""
        return self.path is not None


class ProcessLinkTests(unittest.TestCase):
    def read(self, api):
        with patch("gputaskman.webview.sys.platform", "win32"), \
                patch("gputaskman.webview._windows_api", return_value=(api, api)):
            return read_process_link(4210)

    def test_reader_uses_one_limited_handle_and_closes_it(self):
        api = FakeWindows()
        self.assertEqual(self.read(api), ProcessLink("msedgewebview2.exe", 100.0, 4220))
        self.assertEqual((api.access, api.closed), (0x1000, [7]))

    def test_unreadable_or_exited_process_is_unknown_and_leaks_no_handle(self):
        for name, change in {"query refused": {"status": -1073741790}, "exited": {"exit_status": 0},
                             "other pid": {"pid": 5}, "no times": {"times": 0}, "no image": {"path": None}}.items():
            with self.subTest(name):
                api = FakeWindows(**change)
                self.assertIsNone(self.read(api))
                self.assertEqual(api.closed, [7])
        api = FakeWindows(handle=None)
        self.assertIsNone(self.read(api))
        self.assertEqual(api.closed, [])

    @unittest.skipUnless(sys.platform == "win32", "Windows process handles")
    def test_reader_matches_psutil_for_this_process(self):
        me = psutil.Process()
        found = read_process_link(os.getpid())
        self.assertEqual((found.name.casefold(), found.parent), (me.name().casefold(), me.ppid()))
        self.assertAlmostEqual(found.created, me.create_time(), places=3)
        self.assertIsNone(read_process_link(0))

    @unittest.skipIf(sys.platform == "win32", "reads real processes on Windows")
    def test_reader_is_inert_elsewhere(self):
        self.assertIsNone(read_process_link(os.getpid()))


def visible(widget):
    """What the widget paints on screen, after clipping to its size."""
    return [widget.render_line(y).text for y in range(widget.size.height)]


class WebViewUiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(GpuTaskManager, "poll"))
        self.enterContext(patch("gputaskman.app.BACKEND", "wddm"))
        self.app = GpuTaskManager(interval=60, host=False, system=False)

    async def select(self, pilot, key):
        table = self.app.query_one("#procs", DataTable)
        table.move_cursor(row=table.get_row_index(key))
        await pilot.pause()
        self.assertEqual(self.app.selected_key, key)
        panel = self.app.query_one("#inspector", Static)
        return str(panel.border_title), "\n".join(getattr(part, "plain", "") for part in panel.content.renderables)

    async def test_likely_hosts_are_visible_without_opening_each_command_line(self):
        snap, _ = sample(collector(details()), links())
        expected = {
            "4100": ("WhatsApp.exe? (WebView2)", "Host hint: WhatsApp.exe? (from the WebView2 command line)", "412 MB"),
            "4200": ("SearchHost.exe? (WebView2)", "Host hint: SearchHost.exe? (from the parent chain)", "154 MB"),
            "4300": ("msedgewebview2.exe", None, "86 MB"),
        }
        async with self.app.run_test(size=(180, 50)) as pilot:
            self.app.apply(snap)
            await pilot.pause()
            table = self.app.query_one("#procs", DataTable)
            self.assertEqual({key: table.get_cell(key, "Process").plain for key in expected},
                             {key: label for key, (label, _, _) in expected.items()})
            for key, (_, hint, size) in expected.items():
                with self.subTest(pid=key):
                    title, text = await self.select(pilot, key)
                    self.assertEqual(title, f"msedgewebview2.exe ({key}) - browser")
                    self.assertIn(f"VRAM {size}", text)
                    self.assertEqual(table.get_cell(key, "VRAM").plain, size)
                    self.assertEqual("Host hint" in text, hint is not None)
                    self.assertIn(hint or "", text)
                    self.assertEqual("may not be that app's alone" in text, hint is not None)

    async def test_long_or_markup_names_stay_literal_and_uncertain_on_narrow_and_wide_screens(self):
        long, markup = "Contoso.Desktop.Notifications.Companion.exe", "[bold red]x.exe"
        processes = {
            4100: webview(4100, f"--webview-exe-name={long}"),
            4200: webview(4200, f"--webview-exe-name={markup}"),
            4300: webview(4300, "--webview-exe-name=" + "\u5fae" * 40 + ".exe"),
        }
        snap, _ = sample(collector(processes), {})
        for width in (60, 120):
            with self.subTest(width=width):
                self.app = GpuTaskManager(interval=60, host=False, system=False)
                async with self.app.run_test(size=(width, 50)) as pilot:
                    self.app.apply(snap)
                    await pilot.pause()
                    table = self.app.query_one("#procs", DataTable)
                    rows = visible(table)[1:4]
                    self.assertIn("Contoso.Desktop.Notificatio\u2026? (WebView2)", rows[0])
                    self.assertIn("[bold red]x.exe? (WebView2)", rows[1])
                    self.assertIn("\u2026? (WebView2)", rows[2])
                    self.assertTrue(all(len(line) <= width for line in rows))
                    if width == 120:
                        for size, row in zip(("412 MB", "154 MB", "86 MB"), rows):
                            self.assertIn(size, row)
                    _, text = await self.select(pilot, "4100")
                    self.assertIn(f"Host hint: {long}? (from", text)
                    _, text = await self.select(pilot, "4200")
                    self.assertIn(f"Host hint: {markup}? (from", text)
                    self.assertIn("Host hint: [bold red]x.exe?", "\n".join(visible(self.app.query_one("#inspector"))))
        self.assertTrue(all(process_label(row).cell_len <= 40 for row in snap.procs))

    async def test_sorting_and_redraws_use_the_real_name_and_look_nothing_up(self):
        snap, _ = sample(collector(details()), links())
        async with self.app.run_test(size=(120, 50)) as pilot:
            with patch("gputaskman.collector.read_process_link", side_effect=AssertionError("lookup while drawing")), \
                    patch("gputaskman.collector.resolve_webview_host", side_effect=AssertionError("resolved again")):
                self.app.apply(snap)
                await pilot.pause()
                self.app.sort_idx = next(i for i, (name, _) in enumerate(self.app.sorts) if name == "name")
                with patch("gputaskman.app.process_label", wraps=process_label) as labels:
                    for _ in range(3):
                        self.app.render_table(snap)
                        self.app.render_inspector()
                self.assertEqual([call.args[0].pid for call in labels.call_args_list], [4100, 4200, 4300] * 3)
                self.app.sort_reverse = True
                self.assertEqual([row.pid for row in self.app.visible_rows(snap)], [4300, 4200, 4100])
                await self.select(pilot, "4200")
                await pilot.resize_terminal(60, 40)
                await pilot.pause()
                self.assertEqual(self.app.selected_key, "4200")


if __name__ == "__main__":
    unittest.main()
