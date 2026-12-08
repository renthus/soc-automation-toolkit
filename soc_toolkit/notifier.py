import os
import smtplib
from email.message import EmailMessage


def send_alert_email(to_email: str, subject: str, body: str) -> None:
    """Send an automated SOC incident notification email via SMTP/STARTTLS."""
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASSWORD")
    if not user or not password:
        raise RuntimeError("Set SMTP_USER and SMTP_PASSWORD environment variables.")

    msg = EmailMessage()
    msg["From"] = user
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)
