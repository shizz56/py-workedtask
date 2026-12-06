import sys, tempfile, unittest
from pathlib import Path
from unittest import mock
import anti_cheat

class AntiCheatTests(unittest.TestCase):
    def test_exits_when_debugger_detected(self):
        with self.assertRaises(SystemExit) as ctx:
            anti_cheat.run_checks(processes=["python3"], debugger_detected=True)
        self.assertEqual(ctx.exception.code, anti_cheat.EXIT_DEBUGGER)

    def test_sys_gettrace_triggers_debugger(self):
        prev = sys.gettrace()
        try:
            sys.settrace(lambda f, e, a: None)
            self.assertTrue(anti_cheat.is_debugger_attached())
        finally:
            sys.settrace(prev)

    def test_linux_tracer_pid(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "status"
            p.write_text("TracerPid:\t1234\n")
            self.assertTrue(anti_cheat._check_linux_tracer_pid(p))
            p.write_text("TracerPid:\t0\n")
            self.assertFalse(anti_cheat._check_linux_tracer_pid(p))

    def test_exits_when_suspicious_process_found(self):
        for tool in ("CheatEngine.exe", "x64dbg.exe", "OllyDbg.exe", "ida64.exe"):
            with self.assertRaises(SystemExit) as ctx:
                anti_cheat.run_checks(processes=["bash", tool], debugger_detected=False)
            self.assertEqual(ctx.exception.code, anti_cheat.EXIT_SUSPICIOUS_PROCESS)

    def test_clean_passes(self):
        with mock.patch.object(anti_cheat, "is_debugger_attached", return_value=False), \
             mock.patch.object(anti_cheat, "list_running_processes", return_value=["bash"]):
            self.assertEqual(anti_cheat.main([]), anti_cheat.EXIT_OK)

    def test_cpp_guards(self):
        src = Path(__file__).with_name("AntiCheat.cpp").read_text()
        for token in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "cheatengine.exe", "x64dbg.exe", "ollydbg.exe"):
            self.assertIn(token, src)

if __name__ == "__main__":
    unittest.main()
