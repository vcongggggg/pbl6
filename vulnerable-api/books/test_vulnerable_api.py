import io
import json
import os
import signal
import subprocess
import urllib.request
from unittest.mock import MagicMock, patch

from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client, TestCase
from django.urls import reverse

from books import api_vulnerable
from books.models import Book, Category, Order, OrderItem
from books.vnpay import VNPay


class VulnerableAPITestCase(TestCase):
    def setUp(self):
        os.makedirs(settings.BASE_DIR / "media", exist_ok=True)
        self.client = Client()
        self.user = User.objects.create_superuser(
            username="admin",
            email="admin@bookie.vn",
            password="admin_secret_password"
        )
        self.category = Category.objects.create(name="Cong Nghe")
        self.book = Book.objects.create(
            title="Lap Trinh Python Thuc Chien",
            author="Nguyen Van Cuong",
            price=150000,
            stock=50,
            category=self.category,
        )

    def test_01_sqli_login_auth_bypass(self):
        """Test SQL Injection Auth Bypass on vulnerable_login"""
        # Exploit payload: admin' --
        payload = {"username": "admin' --", "password": "arbitrary_wrong_password"}
        response = self.client.post(
            "/api/v1/vulnerable/auth/login/",
            data=json.dumps(payload),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["user"]["username"], "admin")
        self.assertIn("token", data)

    def test_02_sqli_union_search(self):
        """Test SQL Injection UNION-based data extraction on vulnerable_search"""
        # Normal search
        resp_norm = self.client.get("/api/v1/vulnerable/books/search/?q=Python")
        self.assertEqual(resp_norm.status_code, 200)
        self.assertGreaterEqual(resp_norm.json()["count"], 1)

        # UNION-based attack payload
        payload = "' UNION SELECT 9999, 'EXPLOITED_TITLE', 'HACKER', 500000 --"
        resp_attack = self.client.get(f"/api/v1/vulnerable/books/search/?q={payload}")
        self.assertEqual(resp_attack.status_code, 200)
        results = resp_attack.json()["results"]
        # Injected row should be present
        injected = [r for r in results if r.get("title") == "EXPLOITED_TITLE"]
        self.assertTrue(len(injected) > 0)

    def test_03_xss_stored_and_reflected_reviews(self):
        """Test Stored & Reflected XSS on vulnerable_reviews"""
        xss_payload = "<script>alert('PBL6_STORED_XSS')</script>"
        post_resp = self.client.post(
            "/api/v1/vulnerable/reviews/",
            data=json.dumps({"book_id": self.book.id, "author": "Attacker", "comment": xss_payload}),
            content_type="application/json"
        )
        self.assertEqual(post_resp.status_code, 201)
        self.assertIn(xss_payload, post_resp.json()["review"]["comment"])

        get_resp = self.client.get(f"/api/v1/vulnerable/reviews/?book_id={self.book.id}")
        self.assertEqual(get_resp.status_code, 200)
        comments = [r["comment"] for r in get_resp.json()["reviews"]]
        self.assertIn(xss_payload, comments)

    def test_04_path_traversal_file_download(self):
        """Test Path Traversal / LFI on vulnerable_file_download"""
        # Attempt to read manage.py relative to media/
        response = self.client.get("/api/v1/vulnerable/files/download/?file=../manage.py")
        self.assertEqual(response.status_code, 200)
        self.assertIn("DJANGO_SETTINGS_MODULE", response.content.decode("utf-8"))

    def test_05_command_injection_ping(self):
        """Test Command Injection on vulnerable_admin_ping"""
        response = self.client.post(
            "/api/v1/vulnerable/admin/ping/",
            data=json.dumps({"host": "127.0.0.1"}),
            content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("output", response.json())

    def test_06_openapi_spec_and_docs(self):
        """Test OpenAPI 3.0 schema generation for AI Attack Planner"""
        resp_json = self.client.get("/api/v1/vulnerable/openapi.json")
        self.assertEqual(resp_json.status_code, 200)
        spec = resp_json.json()
        self.assertEqual(spec["openapi"], "3.0.3")
        self.assertIn("/api/v1/vulnerable/auth/login/", spec["paths"])
        self.assertIn("/api/v1/vulnerable/books/search/", spec["paths"])

        resp_ui = self.client.get("/api/v1/vulnerable/docs/")
        self.assertEqual(resp_ui.status_code, 200)
        self.assertIn("SwaggerUIBundle", resp_ui.content.decode("utf-8"))

    def test_07_order_detail_bola_and_non_duplicate_status(self):
        """Test BOLA GET/PATCH on vulnerable_order_detail and non-colliding order_status key."""
        order = Order.objects.create(user=self.user, status="confirmed", shipping_address="123 Lab St")
        OrderItem.objects.create(order=order, book=self.book, quantity=2, price=150000)

        get_resp = self.client.get(f"/api/v1/vulnerable/orders/{order.id}/")
        self.assertEqual(get_resp.status_code, 200)
        body = get_resp.json()
        self.assertEqual(body["status"], "success")
        self.assertEqual(body["order_status"], "confirmed")
        self.assertEqual(body["order_id"], order.id)

        patch_resp = self.client.patch(
            f"/api/v1/vulnerable/orders/{order.id}/",
            data=json.dumps({"status": "cancelled", "shipping_address": "999 Altered"}),
            content_type="application/json",
        )
        self.assertEqual(patch_resp.status_code, 200)
        order.refresh_from_db()
        self.assertEqual(order.status, "cancelled")

        self.assertEqual(self.client.get("/api/v1/vulnerable/orders/999999/").status_code, 404)
        bad_json = self.client.patch(
            f"/api/v1/vulnerable/orders/{order.id}/",
            data=json.dumps(["not", "a", "dict"]),
            content_type="application/json",
        )
        self.assertEqual(bad_json.status_code, 400)

    def test_08_fetch_cover_ssrf_and_validation(self):
        """Test vulnerable_fetch_cover GET/POST and non-dict JSON handling."""
        self.assertEqual(self.client.get("/api/v1/vulnerable/books/fetch-cover/").status_code, 400)
        bad_post = self.client.post(
            "/api/v1/vulnerable/books/fetch-cover/",
            data=json.dumps("not-an-object"),
            content_type="application/json",
        )
        self.assertEqual(bad_post.status_code, 400)

        class _FakeResp(io.BytesIO):
            status = 200
            headers = {"content-type": "text/plain"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch.object(urllib.request, "urlopen", return_value=_FakeResp(b"COVER_OK")):
            resp = self.client.get("/api/v1/vulnerable/books/fetch-cover/?url=http://127.0.0.1:9999/cover")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["vulnerability"], "SSRF")
        self.assertEqual(resp.json()["body_preview"], "COVER_OK")

    def test_09_profile_update_mass_assignment_and_save_error_handled(self):
        """Test vulnerable_profile_update mass assignment and 400 handling on invalid save."""
        regular = User.objects.create_user(username="bob", email="bob@bookie.vn", password="pw")
        resp = self.client.post(
            "/api/v1/vulnerable/users/profile/update/",
            data=json.dumps({"user_id": regular.id, "is_staff": True, "is_superuser": True}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        regular.refresh_from_db()
        self.assertTrue(regular.is_staff)
        self.assertTrue(regular.is_superuser)

        # Invalid field assignment (NULL username) must return 400, not crash 500
        err_resp = self.client.post(
            "/api/v1/vulnerable/users/profile/update/",
            data=json.dumps({"user_id": regular.id, "username": None}),
            content_type="application/json",
        )
        self.assertEqual(err_resp.status_code, 400)

        non_dict = self.client.post(
            "/api/v1/vulnerable/users/profile/update/",
            data=json.dumps([1, 2]),
            content_type="application/json",
        )
        self.assertEqual(non_dict.status_code, 400)

    def test_10_users_list_excessive_data_exposure(self):
        """Test vulnerable_users_list returns user directory cleanly."""
        resp = self.client.get("/api/v1/vulnerable/users/list/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["vulnerability"], "EXCESSIVE_DATA_EXPOSURE")
        self.assertGreaterEqual(data["count"], 1)
        self.assertTrue(any(u["username"] == "admin" and "internal_secret_token" in u for u in data["users"]))

    def test_11_ping_timeout_bounded_reviews_and_vnpay_missing_key(self):
        """Test A-32/A-33 safety guards: Popen timeout + killpg, deque bound, and missing VNP_HASH_KEY."""
        # S-03: ping uses subprocess.Popen + os.killpg on timeout (not
        # subprocess.run), so mock Popen: 1st communicate() times out,
        # 2nd (after killpg) returns normally.
        mock_proc = MagicMock()
        mock_proc.pid = 4242
        mock_proc.communicate.side_effect = [
            subprocess.TimeoutExpired("ping", 5),
            ("", ""),
        ]
        # Wave 7D #1: signal.SIGKILL does not exist on Windows — compute
        # it once and patch it onto the signal module so the POSIX branch
        # works under a Windows-style signal module.
        sigkill = getattr(signal, "SIGKILL", 9)
        with (
            patch.object(api_vulnerable.subprocess, "Popen", return_value=mock_proc),
            # Wave 7C #1: os.killpg does not exist on Windows — create it
            # when patching, and force the POSIX branch so the killpg
            # path is exercised on every platform.
            patch.object(api_vulnerable.os, "killpg", create=True) as mock_killpg,
            patch.object(api_vulnerable.signal, "SIGKILL", sigkill, create=True),
            patch.object(api_vulnerable.os, "name", "posix"),
        ):
            t_resp = self.client.post(
                "/api/v1/vulnerable/admin/ping/",
                data=json.dumps({"host": "127.0.0.1"}),
                content_type="application/json",
            )
        self.assertEqual(t_resp.status_code, 504)
        self.assertEqual(t_resp.json()["status"], "timeout")
        mock_killpg.assert_called_once_with(4242, sigkill)

        snapshot = list(api_vulnerable._VULNERABLE_REVIEWS)
        try:
            for i in range(210):
                self.client.post(
                    "/api/v1/vulnerable/reviews/",
                    data=json.dumps({"book_id": self.book.id, "author": f"U{i}", "comment": f"c{i}"}),
                    content_type="application/json",
                )
            self.assertEqual(len(api_vulnerable._VULNERABLE_REVIEWS), 200)
        finally:
            api_vulnerable._VULNERABLE_REVIEWS.clear()
            api_vulnerable._VULNERABLE_REVIEWS.extend(snapshot)

        vnp_empty = VNPay(tmn_code="", hash_key=None, return_url="", api_url="")
        self.assertFalse(vnp_empty.validate_response({"vnp_SecureHash": "abc"}))
        with self.assertRaises(ValueError):
            vnp_empty.get_payment_url(order_id=1, amount=1000, order_desc="test", ipaddr="127.0.0.1")

        order = Order.objects.create(user=self.user, payment_method="vnpay", status="pending")
        self.client.force_login(self.user)
        with patch.dict("os.environ", {"VNP_HASH_KEY": "", "VNP_TMN_CODE": "", "VNP_URL": ""}, clear=False):
            pay_resp = self.client.get(reverse("payment_gateway", args=[order.pk]))
        self.assertEqual(pay_resp.status_code, 302)
