"""Wave 7 Should-fix S-03 regression tests (vulnerable-api).

Covers the three api_vulnerable.py fixes:
1. Mass-assignment setattr() failures (is_authenticated, groups) -> 400, not 500.
2. Order PATCH {"status": null} -> 400, not 500.
3. Ping timeout kills the whole process group via Popen + os.killpg (Linux).
"""

import json
import signal
import subprocess
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import Client, TestCase

from books import api_vulnerable
from books.models import Book, Category, Order


class _FakePopen:
    """Minimal Popen stand-in recording constructor kwargs."""

    instances = []
    # Class-level switch: tests set _FakePopen.timeout_on_first_call = True
    # so the first communicate() raises TimeoutExpired.
    timeout_on_first_call = False

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs
        self.pid = 4242
        self.returncode = 0
        self.kill_called = False
        self.communicate_calls = 0
        self.stdout_text = "64 bytes from 127.0.0.1"
        _FakePopen.instances.append(self)

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        if self.timeout_on_first_call and self.communicate_calls == 1:
            raise subprocess.TimeoutExpired("ping", timeout)
        return (self.stdout_text, "")

    def kill(self):
        self.kill_called = True


class Wave7S03TestCase(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username="wave7s03", email="wave7s03@bookie.vn", password="pw"
        )
        self.category = Category.objects.create(name="Wave7S03")
        self.book = Book.objects.create(
            title="Wave7S03 Book", author="Author", price=1000,
            stock=5, category=self.category,
        )

    def _profile_update(self, payload):
        return self.client.post(
            "/api/v1/vulnerable/users/profile/update/",
            data=json.dumps(payload),
            content_type="application/json",
        )

    def test_profile_update_is_authenticated_returns_400(self):
        resp = self._profile_update(
            {"user_id": self.user.id, "is_authenticated": True}
        )
        self.assertEqual(resp.status_code, 400)

    def test_profile_update_groups_returns_400(self):
        resp = self._profile_update(
            {"user_id": self.user.id, "groups": [1]}
        )
        self.assertEqual(resp.status_code, 400)

    def test_order_patch_status_null_returns_400(self):
        order = Order.objects.create(
            user=self.user, status="pending", shipping_address="1 Lab St"
        )
        resp = self.client.patch(
            f"/api/v1/vulnerable/orders/{order.id}/",
            data=json.dumps({"status": None}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        order.refresh_from_db()
        self.assertEqual(order.status, "pending")

    def test_ping_timeout_kills_process_group_and_returns_504(self):
        _FakePopen.instances.clear()
        _FakePopen.timeout_on_first_call = True
        # Wave 7D #1: signal.SIGKILL does not exist on Windows — compute
        # it once and patch it onto the signal module so the POSIX branch
        # works under a Windows-style signal module.
        sigkill = getattr(signal, "SIGKILL", 9)
        try:
            with (
                patch.object(
                    api_vulnerable.subprocess, "Popen", _FakePopen
                ),
                # Wave 7C #1: os.killpg does not exist on Windows — create
                # it when patching, and force the POSIX branch so the
                # killpg path is exercised on every platform.
                patch.object(
                    api_vulnerable.os, "killpg", create=True
                ) as mock_killpg,
                patch.object(api_vulnerable.signal, "SIGKILL", sigkill, create=True),
                patch.object(api_vulnerable.os, "name", "posix"),
            ):
                resp = self.client.post(
                    "/api/v1/vulnerable/admin/ping/",
                    data=json.dumps({"host": "127.0.0.1"}),
                    content_type="application/json",
                )
        finally:
            _FakePopen.timeout_on_first_call = False
        self.assertEqual(resp.status_code, 504)
        self.assertEqual(resp.json()["status"], "timeout")
        mock_killpg.assert_called_once_with(4242, sigkill)
        self.assertEqual(len(_FakePopen.instances), 1)
        self.assertTrue(_FakePopen.instances[0].kwargs["start_new_session"])

    def test_ping_success_uses_popen_session(self):
        _FakePopen.instances.clear()
        with (
            patch.object(api_vulnerable.subprocess, "Popen", _FakePopen),
            # Wave 7C #1: start_new_session is True only on the POSIX
            # branch — force it so this holds on Windows too.
            patch.object(api_vulnerable.os, "name", "posix"),
        ):
            resp = self.client.post(
                "/api/v1/vulnerable/admin/ping/",
                data=json.dumps({"host": "127.0.0.1"}),
                content_type="application/json",
            )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("64 bytes from 127.0.0.1", resp.json()["output"])
        self.assertTrue(_FakePopen.instances[0].kwargs["start_new_session"])

    def test_ping_timeout_on_windows_branch_uses_proc_kill(self):
        """Wave 7C #1: on os.name == "nt" a timeout kills the child with
        proc.kill() (no process groups / killpg on Windows)."""
        _FakePopen.instances.clear()
        _FakePopen.timeout_on_first_call = True
        try:
            with (
                patch.object(api_vulnerable.subprocess, "Popen", _FakePopen),
                patch.object(api_vulnerable.os, "name", "nt"),
            ):
                resp = self.client.post(
                    "/api/v1/vulnerable/admin/ping/",
                    data=json.dumps({"host": "127.0.0.1"}),
                    content_type="application/json",
                )
        finally:
            _FakePopen.timeout_on_first_call = False
        self.assertEqual(resp.status_code, 504)
        self.assertEqual(resp.json()["status"], "timeout")
        self.assertTrue(_FakePopen.instances[0].kill_called)
        self.assertFalse(_FakePopen.instances[0].kwargs["start_new_session"])
