"""Configurable SMTP delivery; no implicit console or fake delivery provider."""
from __future__ import annotations

import ssl
import smtplib
from email.message import EmailMessage
from typing import Protocol
from urllib.parse import quote


class EmailSender(Protocol):
    def send_verification(self, recipient: str, token: str) -> None: ...
    def send_password_reset(self, recipient: str, token: str) -> None: ...


class EmailDeliveryUnavailable(RuntimeError):
    pass


class SMTPEmailSender:
    def __init__(self, *, host: str, port: int, username: str, password: str,
                 sender: str, frontend_base_url: str, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.sender = sender
        self.frontend_base_url = frontend_base_url.rstrip("/")
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings):
        values = (settings.smtp_host, settings.smtp_username, settings.smtp_password, settings.smtp_from_email)
        if not all(values):
            return None
        return cls(host=settings.smtp_host, port=settings.smtp_port, username=settings.smtp_username,
                   password=settings.smtp_password, sender=settings.smtp_from_email,
                   frontend_base_url=settings.frontend_base_url)

    def send_verification(self, recipient: str, token: str) -> None:
        link = f"{self.frontend_base_url}/verify-email?token={quote(token, safe='')}"
        self._send(recipient, "Verify your Project 072 account", f"Verify your email using this link:\n{link}\n")

    def send_password_reset(self, recipient: str, token: str) -> None:
        link = f"{self.frontend_base_url}/reset-password?token={quote(token, safe='')}"
        self._send(recipient, "Reset your Project 072 password", f"Reset your password using this link:\n{link}\n")

    def _send(self, recipient: str, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(body)
        context = ssl.create_default_context()
        try:
            if self.port == 465:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=context) as client:
                    client.login(self.username, self.password)
                    client.send_message(message)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as client:
                    client.ehlo()
                    client.starttls(context=context)
                    client.ehlo()
                    client.login(self.username, self.password)
                    client.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            raise EmailDeliveryUnavailable("Configured SMTP delivery failed") from exc
