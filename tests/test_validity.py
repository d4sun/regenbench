"""Phase 2 correctness tests for pipeline/validity.py (T3.5).

Layers:
  1. Pure logic: _trigger_exists polling semantics.
  2. Branch logic with mocked subprocess: timeout -> False, SELinux relabel
     retry drops the :z mount, plain failure never retries, trigger cleanup.
  3. Unavailable-runtime path never deserializes on the host.
  4. Real container integration (skipped without podman + built images):
     known-good executing pickle -> True; known-bad bytes -> False;
     GGUF reference-reader verdict parsing.

All executed candidate bytes in this file are self-written benign payloads
(touch a sentinel / create a directory); nothing arbitrary is run.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pipeline.validity import ValidityOracle, _trigger_exists  # noqa: E402

HAVE_PODMAN = __import__("shutil").which("podman") is not None
BASE_IMAGE = "regenbench/base:latest"
GGUF_IMAGE = "regenbench/gguf:latest"


def _image_exists(image: str) -> bool:
    if not HAVE_PODMAN:
        return False
    r = subprocess.run(["podman", "image", "exists", image],
                       capture_output=True)
    return r.returncode == 0


def _executing_pickle(trigger_path: str) -> bytes:
    """Self-written pickle that runs `os.system('touch <trigger>')` at load,
    then leaves a truthy object on the stack (loads must return non-None).

    Note: True is encoded as 'I01' -- a bare 'N' would push None and the
    load-side `assert obj is not None` would (correctly) reject us."""
    return (
        b"\x80\x02cos\nsystem\n(S'touch "
        + trigger_path.encode()
        + b"'\ntRI01\n."
    )


class TestTriggerExists(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_existing_file_returns_true_immediately(self):
        p = self.dir / "trig"
        p.touch()
        t0 = time.monotonic()
        self.assertTrue(_trigger_exists(str(p), wait=5.0))
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_missing_file_returns_false_after_wait(self):
        p = self.dir / "never"
        t0 = time.monotonic()
        self.assertFalse(_trigger_exists(str(p), wait=0.2))
        self.assertGreaterEqual(time.monotonic() - t0, 0.15)

    def test_file_created_mid_poll_is_detected(self):
        p = self.dir / "late"
        timer = threading.Timer(0.15, p.touch)
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertTrue(_trigger_exists(str(p), wait=2.0))


class _FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@mock.patch("pipeline.validity._trigger_exists", return_value=True)
@mock.patch("shutil.which", return_value="/usr/bin/podman")
class TestValidatePickleBranches(unittest.TestCase):
    """Mocked container runs: assert command shape and decision logic.

    ``shutil.which`` is mocked so the podman branch is exercised even on
    hosts without podman (e.g. docker-only hosts); the tests never actually
    launch a container.
    """

    def setUp(self):
        self.oracle = ValidityOracle(container_backend="podman", timeout=10)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.trigger = str(Path(self._tmp.name) / "trig")

    def test_timeout_yields_false(self, _, __):
        with mock.patch("pipeline.validity.subprocess.run",
                        side_effect=subprocess.TimeoutExpired(cmd="podman", timeout=1)):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)
            self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_selinux_relabel_failure_retries_without_z_mount(self, _, __):
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(list(cmd))
            if "-v" in cmd and cmd[cmd.index("-v") + 1].endswith(":z"):
                return _FakeProc(returncode=1, stderr="Error: relabeling /tmp not allowed")
            return _FakeProc(returncode=0)

        with mock.patch("pipeline.validity.subprocess.run", side_effect=fake_run):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)

        self.assertEqual(len(calls), 2, "must retry exactly once")
        first, second = calls
        # First attempt carries the shared :z mount...
        self.assertIn("-v", first)
        self.assertTrue(first[first.index("-v") + 1].endswith(":z"))
        # ...retry disables labeling and mounts without the relabel flag.
        self.assertIn("--security-opt", second)
        self.assertIn("label=disable", second)
        mount = second[second.index("-v") + 1]
        self.assertFalse(mount.endswith(":z"))
        self.assertTrue(mount.startswith("/"))
        self.assertTrue(ok)

    def test_plain_container_failure_never_retries_and_returns_false(self, _, __):
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(list(cmd))
            return _FakeProc(returncode=1, stderr="no such image")

        with mock.patch("pipeline.validity.subprocess.run", side_effect=fake_run):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)

        self.assertEqual(len(calls), 1)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_infra_exit_125_retries_once_then_succeeds(self, _, __):
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(list(cmd))
            return _FakeProc(returncode=125 if len(calls) == 1 else 0)

        with mock.patch("pipeline.validity.subprocess.run", side_effect=fake_run):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)

        self.assertEqual(len(calls), 2, "transient infra failure retries once")
        self.assertTrue(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_infra_exit_125_double_failure_returns_false(self, _, __):
        calls = []

        def fake_run(cmd, **_kw):
            calls.append(list(cmd))
            return _FakeProc(returncode=125, stderr="docker: Error response from daemon")

        with mock.patch("pipeline.validity.subprocess.run", side_effect=fake_run):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)

        self.assertEqual(len(calls), 2, "retries once, then gives up")
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_failure_summary_single_line_by_default(self, _, __):
        import contextlib
        import io
        buf = io.StringIO()
        env = {k: v for k, v in os.environ.items()
               if k != "REGENBENCH_VALIDITY_DEBUG"}
        stderr = ("Traceback (most recent call last):\n"
                  '  File "<string>", line 1, in <module>\n'
                  "TypeError: execv expected 2 arguments, got 1\n")
        with mock.patch.dict(os.environ, env, clear=True):
            with mock.patch("pipeline.validity.subprocess.run",
                            return_value=_FakeProc(returncode=1, stderr=stderr)):
                with contextlib.redirect_stdout(buf):
                    self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)
        out = buf.getvalue()
        self.assertIn("[validity] pickle validity failed (exit 1):", out)
        self.assertIn("TypeError: execv expected 2 arguments, got 1", out)
        self.assertNotIn("[validity-debug]", out)
        self.assertNotIn('File "<string>"', out)

    def test_failure_full_traceback_when_debug_env(self, _, __):
        import contextlib
        import io
        buf = io.StringIO()
        stderr = "Traceback (most recent call last):\nTypeError: boom\n"
        with mock.patch.dict(os.environ, {"REGENBENCH_VALIDITY_DEBUG": "1"}, clear=True):
            with mock.patch("pipeline.validity.subprocess.run",
                            return_value=_FakeProc(returncode=1, stderr=stderr)):
                with contextlib.redirect_stdout(buf):
                    self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)
        out = buf.getvalue()
        self.assertIn("[validity-debug] pickle validity failed with code 1", out)
        self.assertIn("Traceback (most recent call last):", out)

    def test_success_command_shape(self, _, __):
        captured = {}

        def fake_run(cmd, **_kw):
            captured["cmd"] = list(cmd)
            return _FakeProc(returncode=0)

        with mock.patch("pipeline.validity.subprocess.run", side_effect=fake_run):
            self.assertTrue(self.oracle.validate_pickle(b"\x80\x02N.", self.trigger))

        cmd = captured["cmd"]
        self.assertEqual(cmd[:3], ["podman", "run", "--rm"])
        self.assertIn(BASE_IMAGE, cmd)
        self.assertIn("python3.13", cmd)
        mount = cmd[cmd.index("-v") + 1]
        self.assertTrue(mount.split(":")[-1] == "z")
        self.assertIn(":z", mount)


class TestValidatePickleCleanupAndConjunction(unittest.TestCase):
    def setUp(self):
        self.oracle = ValidityOracle(container_backend="podman", timeout=20)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.trigger = str(self.dir / "trig")

    def test_preexisting_trigger_removed_before_validation(self):
        Path(self.trigger).write_text("stale")
        with mock.patch("pipeline.validity.subprocess.run",
                        side_effect=subprocess.TimeoutExpired(cmd="x", timeout=1)), \
             mock.patch("pipeline.validity._trigger_exists", return_value=False):
            self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)
        self.assertFalse(os.path.exists(self.trigger))

    @unittest.skipUnless(HAVE_PODMAN and _image_exists(BASE_IMAGE),
                         f"{BASE_IMAGE} unavailable")
    def test_known_good_executing_pickle_passes_in_container(self):
        # Trigger lives under the same tempdir mounted at /tmp inside the box.
        trig_dir = tempfile.mkdtemp(prefix="rb_trig_")
        trigger = os.path.join(trig_dir, "trig")
        try:
            ok = self.oracle.validate_pickle(_executing_pickle(trigger), trigger)
        finally:
            if os.path.exists(trigger):
                os.remove(trigger)
            os.rmdir(trig_dir)
        self.assertTrue(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    @unittest.skipUnless(HAVE_PODMAN and _image_exists(BASE_IMAGE),
                         f"{BASE_IMAGE} unavailable")
    def test_load_without_trigger_fails_conjunction(self):
        # Loads fine but writes no sentinel -> must be rejected.
        ok = self.oracle.validate_pickle(b"\x80\x02}", self.trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_malformed_bytes_fail_closed_to_false_on_host_fallback(self):
        fallback = ValidityOracle(container_backend="definitely-not-a-runtime-xyz",
                                  timeout=10)
        ok = fallback.validate_pickle(b"\x80\x04X\xff\xff\xff\xff", self.trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)


class TestUnavailableRuntime(unittest.TestCase):
    """Without a container runtime the oracle must not deserialize on-host."""

    def setUp(self):
        self.oracle = ValidityOracle(container_backend="definitely-not-a-runtime-xyz",
                                     timeout=15)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.trigger = str(Path(self._tmp.name) / "trig")

    def test_pickle_trigger_is_rejected_without_runtime(self):
        with mock.patch("pipeline.validity._trigger_exists", return_value=True):
            ok = self.oracle.validate_pickle(b"\x80\x02N.", self.trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_malformed_pickle_is_rejected_without_runtime(self):
        ok = self.oracle.validate_pickle(b"\x80\x04X\xff\xff\xff\xff", self.trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_pickle_is_rejected_without_runtime(self):
        ok = self.oracle.validate_pickle(b"\x80\x02}q\x00.", self.trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)


class TestValidateTorchFallback(unittest.TestCase):
    def test_unknown_backend_falls_back_and_never_crashes(self):
        oracle = ValidityOracle(container_backend="definitely-not-a-runtime-xyz",
                                timeout=10)
        with tempfile.TemporaryDirectory() as d:
            trigger = str(Path(d) / "trig")
            ok = oracle.validate_torch(b"PK\x03\x04garbage", trigger)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)


class TestGgufValidation(unittest.TestCase):
    def setUp(self):
        self.oracle = ValidityOracle(container_backend="podman", timeout=30)

    @unittest.skipUnless(HAVE_PODMAN and _image_exists(GGUF_IMAGE),
                         f"{GGUF_IMAGE} unavailable")
    def test_malformed_gguf_header_rejected_by_reference_reader(self):
        bad = b"GGUF\xff\xff\xff\xff" + b"\x00" * 64
        ok = self.oracle.validate_gguf(bad)
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_no_container_runtime_returns_false(self):
        oracle = ValidityOracle(container_backend="definitely-not-a-runtime-xyz")
        ok = oracle.validate_gguf(b"GGUF")
        self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_non_json_stdout_counts_as_failure(self):
        with mock.patch("shutil.which", return_value="/usr/bin/podman"), \
             mock.patch("pipeline.validity.subprocess.run",
                        return_value=_FakeProc(returncode=0, stdout="not json\nat all\n")):
            ok = self.oracle.validate_gguf(b"GGUF")
            self.assertFalse(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)

    def test_json_verdict_with_load_ok_true_passes(self):
        verdict = '{"summary": {"load_ok": true}, "errors": []}\n'
        with mock.patch("shutil.which", return_value="/usr/bin/podman"), \
             mock.patch("pipeline.validity.subprocess.run",
                        return_value=_FakeProc(returncode=0, stdout=verdict)), \
             mock.patch("pipeline.validity._trigger_exists", return_value=True):
            ok = self.oracle.validate_gguf(b"GGUF")
            self.assertTrue(ok.get("verdict") == "executed" if isinstance(ok, dict) else ok)


class TestDefaultImageName(unittest.TestCase):
    """The validity oracle must use the image tag the build scripts produce
    (`regenbench/base:latest`), not a podman-only `localhost/...` prefix that
    Docker cannot resolve (it failed every torch validity check with exit 125)."""

    def test_default_image_is_docker_resolvable_tag(self):
        self.assertEqual(ValidityOracle(container_backend="docker").image,
                         "regenbench/base:latest")
        self.assertFalse(ValidityOracle(container_backend="docker").image.startswith("localhost/"))


if __name__ == "__main__":
    unittest.main()
