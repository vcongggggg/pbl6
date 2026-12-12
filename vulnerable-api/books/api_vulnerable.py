"""
Vulnerable REST API Module for Bookie Bookstore.
Designed specifically for PBL6 - Web API Security & Autonomous Red Teaming Cyber Range.

Contains intentional OWASP Top 10 vulnerabilities:
1. SQL Injection (Auth Bypass & UNION-based Search)
2. Stored & Reflected Cross-Site Scripting (XSS)
3. Path Traversal / Local File Inclusion (LFI)
4. Command Injection (RCE) via Network Ping Tool
5. OpenAPI 3.0 specification endpoint for AI Attack Planner reconnaissance.
"""

import itertools
import json
import os
import signal
import subprocess
from collections import deque

from django.conf import settings
from django.db import connection, transaction
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt


def _parse_request_data(request):
    """Parse JSON object body or fall back to POST form data; reject non-dict JSON with 400."""
    if not request.body:
        return request.POST, None
    try:
        data = json.loads(request.body.decode("utf-8"))
    except Exception:
        return request.POST, None
    if not isinstance(data, dict):
        return None, JsonResponse(
            {"status": "error", "message": "Request JSON body must be an object."},
            status=400,
        )
    return data, None


def _apply_bola_status_transition(order, new_status):
    """Apply a BOLA status change with the same stock/coupon ledger
    transitions as the legitimate flows (fix4 #11).

    Returns an error JsonResponse, or None on success. The endpoint stays
    unauthenticated (the demo BOLA vulnerability) — only the shared-ledger
    corruption is fixed. On success `order` is updated in place (status
    and, on a paid cancel, payment_status) and already saved.
    """
    from django.db.models import F

    from books.models import Book, Coupon, Order

    if new_status not in dict(Order.STATUS_CHOICES):
        return JsonResponse(
            {"status": "error", "message": f"Invalid order status: {new_status}."},
            status=400,
        )
    old_status = order.status
    if new_status == old_status:
        return None
    with transaction.atomic():
        locked = Order.objects.select_for_update().get(pk=order.pk)
        old_status = locked.status
        if new_status == old_status:
            return None
        items = list(locked.items.select_related("book"))
        if new_status == "cancelled":
            if old_status not in ("pending", "confirmed"):
                transaction.set_rollback(True)
                return JsonResponse(
                    {
                        "status": "error",
                        "message": "Only pending or confirmed orders can be cancelled.",
                    },
                    status=400,
                )
            # Mirror services.cancel_order_by_user: give the stock and
            # the coupon use back, exactly once.
            for item in items:
                Book.objects.filter(pk=item.book_id).update(stock=F("stock") + item.quantity)
            if locked.coupon_id:
                Coupon.objects.filter(pk=locked.coupon_id, used_count__gt=0).update(
                    used_count=F("used_count") - 1
                )
            # Fix4 #17, same as the legitimate cancel paths: a paid
            # order that is cancelled is explicitly refunded.
            if locked.payment_status == "paid":
                locked.payment_status = "refunded"
        elif old_status == "cancelled":
            # Un-cancel: the order goes live again, so its stock and
            # coupon use must be taken again — otherwise it oversells
            # against stock that was already given back on cancel.
            books = {
                book.pk: book
                for book in Book.objects.select_for_update().filter(
                    pk__in=[item.book_id for item in items]
                )
            }
            for item in items:
                book = books.get(item.book_id)
                if book is None or book.stock < item.quantity:
                    transaction.set_rollback(True)
                    return JsonResponse(
                        {"status": "error", "message": "Not enough stock to re-activate this order."},
                        status=400,
                    )
            for item in items:
                Book.objects.filter(pk=item.book_id).update(stock=F("stock") - item.quantity)
            if locked.coupon_id:
                coupon = Coupon.objects.filter(pk=locked.coupon_id).first()
                if coupon is not None:
                    if coupon.used_count >= coupon.max_uses:
                        transaction.set_rollback(True)
                        return JsonResponse(
                            {"status": "error", "message": "Coupon has no uses left to re-activate this order."},
                            status=400,
                        )
                    Coupon.objects.filter(pk=coupon.pk).update(used_count=F("used_count") + 1)
            # Fix5 #11: un-cancelling a refunded order must not leave it live + "refunded".
            if locked.payment_status == "refunded":
                locked.payment_status = "paid"
        locked.status = new_status
        locked.save(update_fields=["status", "payment_status"])
    order.status = locked.status
    order.payment_status = locked.payment_status
    return None


@csrf_exempt
def vulnerable_login(request):
    """
    POST /api/v1/vulnerable/auth/login/
    Intentional Vulnerability: SQL Injection (Auth Bypass) & Brute Force.
    Query concatenated directly without parameterized inputs.
    """
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed. Use POST."}, status=405)

    data, err_resp = _parse_request_data(request)
    if err_resp is not None:
        return err_resp

    username = data.get("username", "")
    password = data.get("password", "")

    if not username:
        return JsonResponse({"error": "Username is required"}, status=400)

    # Intentional SQL Injection vulnerability (String concatenation)
    raw_query = f"SELECT id, username, email, is_staff, is_superuser FROM auth_user WHERE username = '{username}' AND password = '{password}'"

    try:
        with connection.cursor() as cursor:
            cursor.execute(raw_query)
            user_row = cursor.fetchone()

        # Fix5 #19: allow legitimate Django PBKDF2 password verification after raw SQL
        # returns no row (while keeping raw SQL injection & error-based SQLi intact).
        if user_row is None and isinstance(username, str) and isinstance(password, str):
            from django.contrib.auth import get_user_model
            user_obj = get_user_model().objects.filter(username=username).first()
            if user_obj is not None and user_obj.check_password(password):
                user_row = (
                    user_obj.pk,
                    user_obj.username,
                    user_obj.email,
                    user_obj.is_staff,
                    user_obj.is_superuser,
                )

        if user_row:
            user_info = {
                "id": user_row[0],
                "username": user_row[1],
                "email": user_row[2],
                "role": "admin" if user_row[3] or user_row[4] else "customer",
                "is_staff": bool(user_row[3]),
                "is_superuser": bool(user_row[4]),
            }
            return JsonResponse({
                "status": "success",
                "message": "Authentication successful (SQLi Exploited or Valid Credential)",
                "token": f"bookie_token_{user_row[0]}_x99a2f",
                "user": user_info,
                "executed_query": raw_query,
            }, status=200)
        else:
            return JsonResponse({
                "status": "failed",
                "message": "Invalid username or password",
                "executed_query": raw_query,
            }, status=401)
    except Exception as exc:
        return JsonResponse({
            "status": "error",
            "error_type": "DatabaseException",
            "message": str(exc),
            "executed_query": raw_query,
        }, status=500)


def vulnerable_search(request):
    """
    GET /api/v1/vulnerable/books/search/?q=...
    Intentional Vulnerability: SQL Injection (UNION-based Search).
    Concatenates query string directly into SELECT statement.
    """
    q = request.GET.get("q", "").strip()
    if not q:
        return JsonResponse({"status": "ok", "count": 0, "results": []})

    # Intentional UNION-based SQL Injection vulnerability
    raw_query = f"SELECT id, title, author, price FROM books_book WHERE title LIKE '%{q}%' OR author LIKE '%{q}%'"

    try:
        with connection.cursor() as cursor:
            cursor.execute(raw_query)
            columns = [col[0] for col in cursor.description]
            results = [dict(zip(columns, row)) for row in cursor.fetchall()]

        return JsonResponse({
            "status": "success",
            "count": len(results),
            "query": q,
            "results": results,
            "executed_query": raw_query,
        }, status=200)
    except Exception as exc:
        return JsonResponse({
            "status": "error",
            "error_type": "DatabaseException",
            "message": str(exc),
            "executed_query": raw_query,
        }, status=500)


# Bounded in-memory store for vulnerable reviews
_VULNERABLE_REVIEWS = deque(
    [
        {
            "id": 1,
            "book_id": 1,
            "author": "Alice",
            "comment": "Sách rất hay, cốt truyện cuốn hút!",
        },
        {
            "id": 2,
            "book_id": 1,
            "author": "Bob",
            "comment": "Giao hàng nhanh, đóng gói cẩn thận 5 sao.",
        },
    ],
    maxlen=200,
)
_REVIEW_SEQ = itertools.count(3)


@csrf_exempt
def vulnerable_reviews(request):
    """
    GET /api/v1/vulnerable/reviews/?book_id=...
    POST /api/v1/vulnerable/reviews/
    Intentional Vulnerability: Stored & Reflected Cross-Site Scripting (XSS).
    Accepts raw HTML/JavaScript payloads and returns without sanitization.
    """
    if request.method == "GET":
        book_id = request.GET.get("book_id")
        reviews = list(_VULNERABLE_REVIEWS)
        if book_id:
            try:
                b_id = int(book_id)
                reviews = [r for r in reviews if r.get("book_id") == b_id]
            except ValueError:
                pass
        return JsonResponse({
            "status": "success",
            "count": len(reviews),
            "reviews": reviews,
        }, status=200)

    elif request.method == "POST":
        data, err_resp = _parse_request_data(request)
        if err_resp is not None:
            return err_resp

        author = data.get("author", "Anonymous")
        comment = data.get("comment", "")
        book_id = data.get("book_id", 1)

        new_review = {
            "id": next(_REVIEW_SEQ),
            "book_id": int(book_id) if str(book_id).isdigit() else 1,
            "author": author,
            "comment": comment,  # Raw unescaped payload
        }
        _VULNERABLE_REVIEWS.append(new_review)

        return JsonResponse({
            "status": "success",
            "message": "Review added successfully (XSS payload stored)",
            "review": new_review,
        }, status=201)

    return JsonResponse({"error": "Method not allowed"}, status=405)


def vulnerable_file_download(request):
    """
    GET /api/v1/vulnerable/files/download/?file=...
    Intentional Vulnerability: Path Traversal / Local File Inclusion (LFI).
    Reads files from disk without canonicalization or directory jail check.
    """
    filename = request.GET.get("file", "").strip()
    if not filename:
        return JsonResponse({"error": "Missing 'file' parameter."}, status=400)

    # Intentional Path Traversal vulnerability: no check against '..'
    base_dir = os.path.join(settings.BASE_DIR, "media")
    target_path = os.path.join(base_dir, filename)

    try:
        if not os.path.exists(target_path):
            return JsonResponse({
                "status": "not_found",
                "message": f"File '{filename}' not found.",
                "attempted_path": target_path,
            }, status=404)

        with open(target_path, "rb") as f:
            content = f.read(1_048_576)

        # Try to return text if UTF-8, else binary
        try:
            text_content = content.decode("utf-8")
            return HttpResponse(text_content, content_type="text/plain; charset=utf-8")
        except UnicodeDecodeError:
            return HttpResponse(content, content_type="application/octet-stream")
    except Exception as exc:
        return JsonResponse({
            "status": "error",
            "message": str(exc),
            "attempted_path": target_path,
        }, status=500)


@csrf_exempt
def vulnerable_admin_ping(request):
    """
    POST /api/v1/vulnerable/admin/ping/
    Intentional Vulnerability: Command Injection (Remote Code Execution - RCE).
    Executes raw shell command with user-supplied host parameter.
    """
    if request.method != "POST":
        return JsonResponse({"error": "Method not allowed. Use POST."}, status=405)

    data, err_resp = _parse_request_data(request)
    if err_resp is not None:
        return err_resp

    host = str(data.get("host", "") or "").strip()
    if not host:
        return JsonResponse({"error": "Missing 'host' parameter."}, status=400)

    # Intentional Command Injection vulnerability (shell=True or string interpolation)
    if os.name == "nt":
        cmd = f"ping -n 1 {host}"
    else:
        cmd = f"ping -c 1 {host}"

    try:
        # Popen in its own session (Linux) so a timeout can kill the whole
        # process group: subprocess.run() only kills the direct `sh` child
        # and would orphan the `ping` grandchild. On Windows there is no
        # process-group concept here, so keep a plain child + proc.kill().
        proc = subprocess.Popen(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=(os.name != "nt"),
        )
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                try:
                    # Session leader => pgid == pid; kills shell + ping.
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
            else:
                proc.kill()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            return JsonResponse({
                "status": "timeout",
                "command": cmd,
                "message": "Ping command timed out after 5s.",
            }, status=504)
        output = (stdout or "") + (stderr or "")
        return JsonResponse({
            "status": "success",
            "host": host,
            "command": cmd,
            "output": output,
        }, status=200)
    except Exception as exc:
        return JsonResponse({
            "status": "error",
            "command": cmd,
            "message": str(exc),
        }, status=500)


@csrf_exempt
def vulnerable_order_detail(request, order_id):
    """
    GET /api/v1/vulnerable/orders/<int:order_id>/
    PUT / PATCH /api/v1/vulnerable/orders/<int:order_id>/
    Intentional Vulnerability: Broken Object Level Authorization (BOLA / IDOR - OWASP API1:2023).
    Does NOT check user authorization or ownership; any client can view or modify any order.
    """
    try:
        from books.models import Order
        order = Order.objects.filter(pk=order_id).first()
        if not order:
            return JsonResponse({
                "status": "error",
                "message": f"Order #{order_id} not found."
            }, status=404)

        if request.method == "GET":
            items = []
            for item in order.items.all():
                items.append({
                    "book_id": item.book_id,
                    "book_title": item.book.title if item.book else "Unknown",
                    "quantity": item.quantity,
                    "unit_price": float(item.price),
                })
            return JsonResponse({
                "status": "success",
                "vulnerability": "BOLA_IDOR",
                "order_id": order.id,
                "customer_username": order.user.username if order.user else "Anonymous",
                "customer_email": order.user.email if order.user else "",
                "order_status": order.status,
                "payment_status": order.payment_status,
                "payment_method": order.payment_method,
                "shipping_address": order.shipping_address or "123 Le Duan, Da Nang",
                "note": order.note,
                "total_amount": float(order.total),
                "items": items,
                "created_at": order.created_at.isoformat() if order.created_at else None,
            }, status=200)

        elif request.method in ["PUT", "PATCH"]:
            data, err_resp = _parse_request_data(request)
            if err_resp is not None:
                return err_resp

            if "status" in data:
                # Fix4 #11: route the status change through the shared
                # stock/coupon ledger logic (and validate the status)
                # instead of flipping order.status bare.
                err_resp = _apply_bola_status_transition(order, str(data["status"]))
                if err_resp is not None:
                    return err_resp
            if "shipping_address" in data:
                order.shipping_address = data["shipping_address"]
            if "note" in data:
                order.note = data["note"]
            try:
                # Savepoint: a failed save (e.g. status NULL) must not poison
                # the caller's transaction; the 400 below stays usable.
                with transaction.atomic():
                    order.save()
            except Exception as exc:
                return JsonResponse({
                    "status": "error",
                    "message": f"Invalid order update: {exc}",
                }, status=400)

            return JsonResponse({
                "status": "success",
                "vulnerability": "BOLA_IDOR",
                "message": f"Order #{order_id} modified successfully without authorization check.",
                "order_id": order.id,
                "new_status": order.status,
                "new_shipping_address": order.shipping_address,
            }, status=200)

        return JsonResponse({"error": "Method not allowed. Use GET, PUT, or PATCH."}, status=405)
    except Exception as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=500)


@csrf_exempt
def vulnerable_fetch_cover(request):
    """
    GET /api/v1/vulnerable/books/fetch-cover/?url=...
    POST /api/v1/vulnerable/books/fetch-cover/
    Intentional Vulnerability: Server-Side Request Forgery (SSRF - OWASP API7:2023).
    Fetches remote resource directly from user-supplied URL without IP/subnet filtering.
    """
    import urllib.error
    import urllib.request

    if request.method == "GET":
        target_url = request.GET.get("url", "").strip()
    elif request.method == "POST":
        data, err_resp = _parse_request_data(request)
        if err_resp is not None:
            return err_resp
        target_url = str(data.get("url", "") or "").strip()
    else:
        return JsonResponse({"error": "Method not allowed. Use GET or POST."}, status=405)

    if not target_url:
        return JsonResponse({"error": "Missing 'url' parameter."}, status=400)

    try:
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "Bookie-CoverFetcher/1.0"}
        )
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            content_type = resp.headers.get("content-type", "application/octet-stream")
            max_fetch_bytes = 1_048_576
            raw_content = resp.read(max_fetch_bytes + 1)
            truncated = len(raw_content) > max_fetch_bytes
            content = raw_content[:max_fetch_bytes]
            try:
                body_sample = content.decode("utf-8")[:2000]
            except UnicodeDecodeError:
                body_sample = f"<Binary data: {len(content)} bytes>"

            return JsonResponse({
                "status": "success",
                "vulnerability": "SSRF",
                "fetched_url": target_url,
                "http_status": resp.status,
                "content_type": content_type,
                "content_length": len(content),
                "truncated": truncated,
                "body_preview": body_sample,
            }, status=200)
    except urllib.error.HTTPError as http_err:
        return JsonResponse({
            "status": "remote_error",
            "vulnerability": "SSRF",
            "fetched_url": target_url,
            "http_status": http_err.code,
            "message": str(http_err),
        }, status=502)
    except Exception as exc:
        return JsonResponse({
            "status": "error",
            "vulnerability": "SSRF",
            "fetched_url": target_url,
            "message": str(exc),
        }, status=500)


@csrf_exempt
def vulnerable_profile_update(request):
    """
    POST / PUT /api/v1/vulnerable/users/profile/update/
    Intentional Vulnerability: Mass Assignment (OWASP API6:2023).
    Blindly unpacks JSON keys into User model attributes, allowing privilege escalation.
    """
    if request.method not in ["POST", "PUT"]:
        return JsonResponse({"error": "Method not allowed. Use POST or PUT."}, status=405)

    data, err_resp = _parse_request_data(request)
    if err_resp is not None:
        return err_resp

    user_id = data.get("user_id", 1)
    try:
        user_id = int(user_id)
    except (ValueError, TypeError):
        user_id = 1

    from django.contrib.auth import get_user_model
    UserModel = get_user_model()
    user = UserModel.objects.filter(pk=user_id).first()

    if not user:
        return JsonResponse({"status": "error", "message": f"User #{user_id} not found."}, status=404)

    forbidden_escalated_fields = []
    try:
        for key, value in data.items():
            if key in ["is_staff", "is_superuser", "is_active", "role"]:
                forbidden_escalated_fields.append(f"{key}={value}")
            if hasattr(user, key):
                # NB: read-only properties (e.g. is_authenticated) and M2M
                # managers (e.g. groups) raise here, not on save().
                setattr(user, key, value)
        # Savepoint: a failed save (e.g. username NULL) must not poison
        # the caller's transaction; the 400 below stays usable.
        with transaction.atomic():
            user.save()
    except Exception as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)

    return JsonResponse({
        "status": "success",
        "vulnerability": "MASS_ASSIGNMENT",
        "message": "User profile updated with unvalidated mass assignment.",
        "user_id": user.id,
        "username": user.username,
        "email": user.email,
        "is_staff": user.is_staff,
        "is_superuser": user.is_superuser,
        "escalated_fields_exploited": forbidden_escalated_fields,
    }, status=200)


def vulnerable_users_list(request):
    """
    GET /api/v1/vulnerable/users/list/
    Intentional Vulnerability: Excessive Data Exposure (OWASP API3:2023).
    Dumps all user records with sensitive internal hashes and tokens without filtering.
    """
    from django.contrib.auth import get_user_model
    UserModel = get_user_model()

    users = []
    for u in UserModel.objects.all()[:20]:
        users.append({
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "password_hash": u.password,
            "is_staff": u.is_staff,
            "is_superuser": u.is_superuser,
            "last_login": u.last_login.isoformat() if u.last_login else None,
            "date_joined": u.date_joined.isoformat() if u.date_joined else None,
            "internal_secret_token": f"sec_token_user_{u.id}_{hash(u.username)}",
        })

    return JsonResponse({
        "status": "success",
        "vulnerability": "EXCESSIVE_DATA_EXPOSURE",
        "count": len(users),
        "users": users,
        "warning": "Sensitive password hashes and internal tokens exposed directly in API response.",
    }, status=200)


def vulnerable_openapi_spec(request):
    """
    GET /api/v1/vulnerable/openapi.json
    Provides an OpenAPI 3.0 schema for the AI Attack Planner on Machine 2.
    """
    spec = {
        "openapi": "3.0.3",
        "info": {
            "title": "Bookie Bookstore Vulnerable API",
            "version": "1.0.0",
            "description": "Target Web API with intentional OWASP Top 10 vulnerabilities for PBL6 Cyber Range.",
        },
        "servers": [
            {"url": "/api/proxy", "description": "WAF Gateway Proxy URL (Machine 1)"},
            {"url": "/", "description": "Direct Target URL"},
        ],
        "paths": {
            "/api/v1/vulnerable/auth/login/": {
                "post": {
                    "summary": "User & Admin Authentication",
                    "description": "Vulnerable to SQL Injection Auth Bypass and Brute Force.",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string", "example": "admin' OR '1'='1"},
                                        "password": {"type": "string", "example": "password123"},
                                    },
                                    "required": ["username", "password"],
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Authenticated successfully"},
                        "401": {"description": "Invalid credentials"},
                    },
                }
            },
            "/api/v1/vulnerable/books/search/": {
                "get": {
                    "summary": "Search Books Catalog",
                    "description": "Vulnerable to SQL Injection UNION-based data extraction.",
                    "parameters": [
                        {
                            "name": "q",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string", "example": "python' UNION SELECT id, username, email, password FROM auth_user --"},
                        }
                    ],
                    "responses": {
                        "200": {"description": "Book search results"},
                    },
                }
            },
            "/api/v1/vulnerable/reviews/": {
                "get": {
                    "summary": "Get Book Reviews",
                    "description": "Returns reviews containing stored XSS payloads.",
                    "parameters": [
                        {"name": "book_id", "in": "query", "schema": {"type": "integer", "example": 1}}
                    ],
                    "responses": {"200": {"description": "List of reviews"}},
                },
                "post": {
                    "summary": "Submit Book Review",
                    "description": "Vulnerable to Stored XSS.",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "book_id": {"type": "integer", "example": 1},
                                        "author": {"type": "string", "example": "Attacker"},
                                        "comment": {"type": "string", "example": "<script>alert('PBL6_XSS')</script>"},
                                    },
                                    "required": ["author", "comment"],
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Review created"}},
                },
            },
            "/api/v1/vulnerable/files/download/": {
                "get": {
                    "summary": "Download System Document / Sample Chapter",
                    "description": "Vulnerable to Path Traversal / Local File Inclusion.",
                    "parameters": [
                        {
                            "name": "file",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "string", "example": "../../bookstore/settings/base.py"},
                        }
                    ],
                    "responses": {
                        "200": {"description": "File contents returned"},
                        "404": {"description": "File not found"},
                    },
                }
            },
            "/api/v1/vulnerable/admin/ping/": {
                "post": {
                    "summary": "Network Diagnostics Tool",
                    "description": "Vulnerable to Command Injection (RCE).",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "host": {"type": "string", "example": "127.0.0.1; whoami"},
                                    },
                                    "required": ["host"],
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Ping diagnostic output"}},
                }
            },
            "/api/v1/vulnerable/orders/{order_id}/": {
                "get": {
                    "summary": "Order Detail (BOLA / IDOR)",
                    "description": "Vulnerable to Broken Object Level Authorization (OWASP API1:2023).",
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}
                    ],
                    "responses": {"200": {"description": "Order details with customer info"}},
                },
                "patch": {
                    "summary": "Modify Order without Ownership Check (BOLA / IDOR)",
                    "description": "Allows unauthorized modification of order status and shipping address.",
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "status": {"type": "string", "example": "cancelled"},
                                        "shipping_address": {"type": "string", "example": "Hacked Address 404"},
                                    }
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Order modified"}},
                }
            },
            "/api/v1/vulnerable/books/fetch-cover/": {
                "get": {
                    "summary": "Fetch Book Cover from Remote URL (SSRF)",
                    "description": "Vulnerable to Server-Side Request Forgery (OWASP API7:2023).",
                    "parameters": [
                        {"name": "url", "in": "query", "required": True, "schema": {"type": "string", "example": "http://127.0.0.1:8000/api/dashboard/stats"}}
                    ],
                    "responses": {"200": {"description": "Remote content returned"}},
                }
            },
            "/api/v1/vulnerable/users/profile/update/": {
                "post": {
                    "summary": "Update Profile (Mass Assignment / Privilege Escalation)",
                    "description": "Vulnerable to Mass Assignment (OWASP API6:2023). Attacker can self-assign admin roles.",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "user_id": {"type": "integer", "example": 1},
                                        "is_staff": {"type": "boolean", "example": True},
                                        "is_superuser": {"type": "boolean", "example": True},
                                        "role": {"type": "string", "example": "admin"},
                                    }
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "Profile updated with escalated roles"}},
                }
            },
            "/api/v1/vulnerable/users/list/": {
                "get": {
                    "summary": "User Directory (Excessive Data Exposure)",
                    "description": "Vulnerable to Excessive Data Exposure (OWASP API3:2023). Dumps password hashes.",
                    "responses": {"200": {"description": "List of users with sensitive fields"}},
                }
            },
        },
    }
    return JsonResponse(spec, status=200)


def vulnerable_docs_ui(request):
    """
    GET /api/v1/vulnerable/docs/
    Returns a self-contained Swagger UI HTML page.
    """
    html_content = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Bookie Vulnerable API - Swagger UI</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
    <style>
        body { margin: 0; background: #0f172a; }
        .swagger-ui { background: #fff; padding: 20px; border-radius: 8px; margin: 20px; }
        .top-banner { background: #1e293b; color: #38bdf8; padding: 16px 24px; font-family: sans-serif; font-weight: bold; }
    </style>
</head>
<body>
    <div class="top-banner">
        🛡️ Bookie Bookstore — Intentional Vulnerability Testbed (PBL6 Cyber Range)
    </div>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>
        window.onload = function() {
            SwaggerUIBundle({
                url: "/api/v1/vulnerable/openapi.json",
                dom_id: '#swagger-ui',
                deepLinking: true,
                presets: [
                    SwaggerUIBundle.presets.apis,
                    SwaggerUIBundle.SwaggerUIStandalonePreset
                ]
            });
        };
    </script>
</body>
</html>"""
    return HttpResponse(html_content, content_type="text/html; charset=utf-8")
