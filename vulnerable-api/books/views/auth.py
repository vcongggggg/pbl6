from .helpers import *
from .helpers import _client_actor, _rate_limit_response
import logging

logger = logging.getLogger("books.security")

def register(request):
    if request.user.is_authenticated:
        return redirect("home")
    if request.method == "POST":
        limited = _rate_limit_response(
            request,
            "register",
            settings.REGISTER_RATE_LIMIT_REQUESTS,
            settings.REGISTER_RATE_LIMIT_WINDOW,
            "Bạn đăng ký quá nhanh. Vui lòng chờ một lúc rồi thử lại.",
        )
        if limited:
            return limited

        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            try:
                from ..tasks import send_welcome_email_task
                send_welcome_email_task(user.pk)
            except Exception:
                pass  # We don't block the user signup flow if email fails to trigger
            messages.success(request, "Đăng ký thành công! Chào mừng bạn đến Bookie.")
            return redirect("home")
    else:
        form = RegisterForm()
    return render(request, "registration/register.html", {"form": form})


class BookieLoginView(LoginView):
    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            return redirect(settings.LOGIN_REDIRECT_URL)
        
        # Check lockout based on IP
        ip_actor = _client_actor(request)
        ip_lockout_key = f"login_lockout:{ip_actor}"
        if cache.get(ip_lockout_key):
            logger.warning(f"Login attempt blocked due to IP lockout: IP={ip_actor}")
            from django.contrib.auth.forms import AuthenticationForm
            form = AuthenticationForm(request)
            form.cleaned_data = {}
            form.add_error(None, "Tài khoản hoặc thiết bị của bạn tạm thời bị khóa do đăng nhập sai nhiều lần. Vui lòng thử lại sau 15 phút.")
            return render(request, self.template_name or "registration/login.html", {"form": form})
            
        # Check lockout based on username
        if request.method == "POST":
            username = request.POST.get("username", "").strip()
            if username:
                user_lockout_key = f"login_lockout:username:{username.lower()}"
                if cache.get(user_lockout_key):
                    logger.warning(f"Login attempt blocked due to username lockout: Username={username}, IP={ip_actor}")
                    from django.contrib.auth.forms import AuthenticationForm
                    form = AuthenticationForm(request, data=request.POST)
                    form.cleaned_data = {}
                    form.add_error(None, "Tài khoản hoặc thiết bị của bạn tạm thời bị khóa do đăng nhập sai nhiều lần. Vui lòng thử lại sau 15 phút.")
                    return render(request, self.template_name or "registration/login.html", {"form": form})

        return super().dispatch(request, *args, **kwargs)

    @staticmethod
    def _incr_fail_counter(key: str, window: int) -> int:
        if cache.add(key, 1, timeout=window):
            return 1
        try:
            return int(cache.incr(key))
        except (ValueError, TypeError):
            cache.set(key, 1, timeout=window)
            return 1

    def form_invalid(self, form):
        request = self.request
        ip_actor = _client_actor(request)
        username = request.POST.get("username", "").strip()
        window = settings.LOGIN_RATE_LIMIT_LOCKOUT_WINDOW

        ip_fails = self._incr_fail_counter(f"login_failed_count:{ip_actor}", window)

        user_fails = 0
        if username:
            user_fails = self._incr_fail_counter(f"login_failed_count:username:{username.lower()}", window)

        logger.warning(
            f"Failed login attempt: Username={username or 'N/A'}, IP={ip_actor}. "
            f"IP Failures={ip_fails}/{settings.LOGIN_RATE_LIMIT_FAILED_ATTEMPTS}, "
            f"User Failures={user_fails}/{settings.LOGIN_RATE_LIMIT_FAILED_ATTEMPTS}"
        )

        if ip_fails >= settings.LOGIN_RATE_LIMIT_FAILED_ATTEMPTS:
            logger.warning(f"IP locked out: IP={ip_actor} for {window}s")
            cache.set(f"login_lockout:{ip_actor}", True, timeout=window)

        if username and user_fails >= settings.LOGIN_RATE_LIMIT_FAILED_ATTEMPTS:
            logger.warning(f"Username locked out: Username={username} for {window}s")
            cache.set(f"login_lockout:username:{username.lower()}", True, timeout=window)

        return super().form_invalid(form)

    def form_valid(self, form):
        # Clear failures on successful login
        request = self.request
        ip_actor = _client_actor(request)
        username = request.POST.get("username", "").strip()

        logger.info(f"Successful login: Username={username}, IP={ip_actor}")

        cache.delete(f"login_failed_count:{ip_actor}")
        cache.delete(f"login_lockout:{ip_actor}")
        if username:
            cache.delete(f"login_failed_count:username:{username.lower()}")
            cache.delete(f"login_lockout:username:{username.lower()}")

        return super().form_valid(form)
