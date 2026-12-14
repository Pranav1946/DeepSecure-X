import asyncio
import html
import os
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr
from urllib.parse import urlsplit


class EmailConfigurationError(Exception):
    def __init__(self, missing_variables: list[str]):
        self.missing_variables = missing_variables
        names = ", ".join(missing_variables)
        super().__init__(f"Password reset email is not configured. Set: {names}.")


class EmailDeliveryError(Exception):
    pass


@dataclass(frozen=True)
class SMTPConfig:
    host: str
    port: int
    username: str
    password: str
    from_email: str
    frontend_url: str


def get_smtp_config() -> SMTPConfig:
    required = (
        "SMTP_HOST",
        "SMTP_PORT",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_FROM_EMAIL",
        "FRONTEND_URL",
    )
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        raise EmailConfigurationError(missing)

    try:
        port = int(os.environ["SMTP_PORT"])
    except ValueError as exc:
        raise EmailConfigurationError(["SMTP_PORT"]) from exc
    if not 1 <= port <= 65535:
        raise EmailConfigurationError(["SMTP_PORT"])

    from_email = os.environ["SMTP_FROM_EMAIL"].strip()
    parsed_from = parseaddr(from_email)[1]
    if (
        not parsed_from
        or "@" not in parsed_from
        or parsed_from != from_email
        or "\n" in from_email
        or "\r" in from_email
    ):
        raise EmailConfigurationError(["SMTP_FROM_EMAIL"])

    frontend_url = os.environ["FRONTEND_URL"].strip().rstrip("/")
    try:
        parsed_url = urlsplit(frontend_url)
        parsed_url.port
    except ValueError as exc:
        raise EmailConfigurationError(["FRONTEND_URL"]) from exc
    if (
        parsed_url.scheme not in {"http", "https"}
        or not parsed_url.netloc
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise EmailConfigurationError(["FRONTEND_URL"])
    if (
        os.getenv("ENVIRONMENT", "development").lower() == "production"
        and parsed_url.scheme != "https"
    ):
        raise EmailConfigurationError(["FRONTEND_URL (must use HTTPS in production)"])

    return SMTPConfig(
        host=os.environ["SMTP_HOST"].strip(),
        port=port,
        username=os.environ["SMTP_USERNAME"],
        password=os.environ["SMTP_PASSWORD"],
        from_email=from_email,
        frontend_url=frontend_url,
    )


def validate_email_configuration() -> None:
    get_smtp_config()


def build_password_reset_link(reset_token: str, config: SMTPConfig | None = None) -> str:
    config = config or get_smtp_config()
    return f"{config.frontend_url}/reset-password#token={reset_token}"


def _send_email(config: SMTPConfig, recipient: str, reset_link: str) -> None:
    message = EmailMessage()
    message["Subject"] = "Reset your DeepSecure-X password"
    message["From"] = config.from_email
    message["To"] = recipient
    message.set_content(
        "We received a request to reset your DeepSecure-X password.\n\n"
        f"Use this link within 15 minutes:\n{reset_link}\n\n"
        "If you did not request a password reset, you can ignore this email. "
        "Your password will not change."
    )
    safe_link = html.escape(reset_link, quote=True)
    message.add_alternative(
        "<!doctype html><html><body>"
        "<main style=\"font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#172033\">"
        "<h1 style=\"color:#176b87\">DeepSecure-X</h1>"
        "<h2>Password reset request</h2>"
        "<p>We received a request to reset your DeepSecure-X password.</p>"
        f"<p><a href=\"{safe_link}\" style=\"display:inline-block;padding:12px 20px;"
        "background:#176b87;color:#fff;text-decoration:none;border-radius:6px\">"
        "Reset password</a></p>"
        "<p>This link expires in 15 minutes.</p>"
        "<p>If you did not request this reset, ignore this email. Your password "
        "will not change.</p></main></body></html>",
        subtype="html",
    )

    context = ssl.create_default_context()
    if config.port == 465:
        with smtplib.SMTP_SSL(
            config.host,
            config.port,
            timeout=15,
            context=context,
        ) as smtp:
            smtp.login(config.username, config.password)
            smtp.send_message(message)
        return

    with smtplib.SMTP(config.host, config.port, timeout=15) as smtp:
        smtp.ehlo()
        smtp.starttls(context=context)
        smtp.ehlo()
        smtp.login(config.username, config.password)
        smtp.send_message(message)


async def send_password_reset_email(recipient: str, reset_link: str) -> None:
    config = get_smtp_config()
    try:
        await asyncio.to_thread(_send_email, config, recipient, reset_link)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("Unable to deliver password reset email.") from exc
