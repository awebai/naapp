"""Sending a naapp's links and notices by email, over SMTP with TLS required.

:meth:`EmailSettings.from_env` reads the configuration under the app's prefix
and fails at startup if anything is missing or malformed: ``<PREFIX>EMAIL_SMTP_HOST``,
``_SMTP_PORT``, ``_TLS`` (``starttls`` or ``implicit``; there is no plaintext),
``_USERNAME``, ``_PASSWORD_FILE`` (a key file, read with
:func:`aweb_naapp.key_file.read_key_file`; the password is never taken from the
environment), ``_FROM``, and optionally ``_CA_FILE`` for a private CA.

:meth:`EmailSettings.from_env_if_set` reads the same settings for an app that
may run with mail unset: it answers ``None`` when none of the settings that name
a mail service is given (``_SMTP_HOST``, ``_USERNAME``, ``_PASSWORD_FILE``,
``_FROM``; the port, TLS mode and CA file only shape one), and otherwise reads
them as :meth:`EmailSettings.from_env` does, so half-set mail still fails at
startup. A :class:`Mailer` without settings refuses every message with
``not_configured`` and sends nothing; its :attr:`Mailer.state` is the health
label an operator reads.

:meth:`Mailer.send` sends one message to one recipient, text and HTML as
multipart/alternative, through the standard library's smtplib in a worker
thread. The server's certificate is verified; if TLS cannot be had, nothing is
sent. There are no retries: the caller decides. A failure raises
:class:`EmailNotSent` with a code. Neither errors nor logs ever carry the body,
which may hold a bearer link, or the password; logs name the recipient masked.

Imports only the standard library.
"""

from __future__ import annotations

import asyncio
import logging
import os
import smtplib
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import parseaddr
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol

from aweb_naapp.key_file import read_key_file
from aweb_naapp.settings import mounted_value

logger = logging.getLogger(__name__)

Tls = Literal["starttls", "implicit"]
TLS_MODES: tuple[Tls, ...] = ("starttls", "implicit")
DEFAULT_TIMEOUT_SECONDS = 10.0
# The settings that name a mail service; the others only shape one.
IDENTITY_SETTINGS = ("EMAIL_SMTP_HOST", "EMAIL_USERNAME", "EMAIL_PASSWORD_FILE", "EMAIL_FROM")


class MailState(StrEnum):
    """Whether the app sends mail, as its health label reports it."""

    CONFIGURED = "configured"
    NOT_CONFIGURED = "not_configured"


class MailNotConfigured(Exception):
    """An act that owes mail was refused because the deployment has none. It
    is raised before anything is recorded or sent: the act does not happen."""

    code = "mail_not_configured"

    def __init__(self) -> None:
        super().__init__("mail not configured")


class MailDelivery(Protocol):
    @property
    def configured(self) -> bool: ...


def require_mail(delivery: MailDelivery) -> None:
    """Refuse an act that owes mail, before it records anything, when the
    deployment has none. Every place that builds a link or notice for
    delivery calls it first (tests/email/test_mail_owing_acts.py)."""
    if not delivery.configured:
        raise MailNotConfigured()


class EmailNotSent(Exception):
    """A message was not delivered. ``code`` is one of ``not_configured``, ``tls_unavailable``,
    ``auth_failed``, ``recipient_refused``, ``message_refused``,
    ``connection_failed`` or ``timeout``; the message never carries the body."""

    def __init__(self, code: str) -> None:
        super().__init__(f"email not sent: {code}")
        self.code = code


@dataclass(frozen=True)
class Message:
    """One message to one recipient."""

    to: str
    subject: str
    text: str
    html: str


@dataclass(frozen=True)
class EmailSettings:
    host: str
    port: int
    tls: Tls
    username: str
    sender: str
    password: str = field(repr=False)
    ca_file: Path | None = None

    @classmethod
    def from_env_if_set(
        cls, prefix: str, *, environ: Mapping[str, str] | None = None
    ) -> EmailSettings | None:
        """``None`` when no setting under ``prefix`` names a mail service, the
        settings otherwise, read as :meth:`from_env` reads them."""
        env = os.environ if environ is None else environ
        given = (
            prefix + name + suffix for name in IDENTITY_SETTINGS for suffix in ("", "_FILE")
        )
        if prefix + "EMAIL_PASSWORD" not in env and not any(env.get(key, "").strip() for key in given):
            return None
        return cls.from_env(prefix, environ=env)

    @classmethod
    def from_env(cls, prefix: str, *, environ: Mapping[str, str] | None = None) -> EmailSettings:
        """The settings under ``prefix``; raises ValueError naming the setting, never its value."""
        env = os.environ if environ is None else environ

        def required(name: str) -> str:
            key = prefix + name
            value = (mounted_value(key, env.get(key), env.get(key + "_FILE")) or "").strip()
            if not value:
                raise ValueError(f"{prefix}{name} is required")
            return value

        if prefix + "EMAIL_PASSWORD" in env:
            raise ValueError(
                f"{prefix}EMAIL_PASSWORD is not read; give the password in {prefix}EMAIL_PASSWORD_FILE"
            )
        host = required("EMAIL_SMTP_HOST")
        port_text = required("EMAIL_SMTP_PORT")
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            raise ValueError(f"{prefix}EMAIL_SMTP_PORT must be a port number")
        tls = env.get(prefix + "EMAIL_TLS", "starttls").strip()
        if tls not in TLS_MODES:
            raise ValueError(f"{prefix}EMAIL_TLS must be one of {', '.join(TLS_MODES)}")
        sender = required("EMAIL_FROM")
        if "@" not in parseaddr(sender)[1]:
            raise ValueError(f"{prefix}EMAIL_FROM must hold an email address")
        content = read_key_file(Path(required("EMAIL_PASSWORD_FILE")))
        try:
            password = content.decode("utf-8").removesuffix("\n")
        except UnicodeDecodeError:
            raise ValueError(f"{prefix}EMAIL_PASSWORD_FILE must hold UTF-8 text") from None
        if not password:
            raise ValueError(f"{prefix}EMAIL_PASSWORD_FILE is empty")
        ca_text = env.get(prefix + "EMAIL_CA_FILE", "").strip()
        return cls(
            host=host,
            port=int(port_text),
            tls=tls,  # type: ignore[arg-type]
            username=required("EMAIL_USERNAME"),
            sender=sender,
            password=password,
            ca_file=Path(ca_text) if ca_text else None,
        )


def masked(address: str) -> str:
    """An address as logs may show it: its first character and its domain."""
    local, at, domain = address.partition("@")
    return f"{local[:1]}***@{domain}" if at and local else "***"


class Mailer:
    def __init__(
        self, settings: EmailSettings | None, *, timeout: float = DEFAULT_TIMEOUT_SECONDS
    ) -> None:
        if timeout <= 0:
            raise ValueError("the email timeout must be positive")
        self._settings = settings
        self._timeout = timeout

    @property
    def configured(self) -> bool:
        return self._settings is not None

    @property
    def state(self) -> MailState:
        return MailState.CONFIGURED if self.configured else MailState.NOT_CONFIGURED

    def health_labels(self) -> dict[str, MailState]:
        """The label every app's health reports its mail under."""
        return {"mail": self.state}

    async def send(self, message: Message) -> None:
        """Deliver ``message``, or raise :class:`EmailNotSent`. A header holding a
        line break raises ValueError before anything is sent. Without settings,
        every message is refused with ``not_configured``."""
        if self._settings is None:
            logger.warning("email to %s not sent: not_configured", masked(message.to))
            raise EmailNotSent("not_configured")
        prepared = self._prepared(message)
        try:
            await asyncio.to_thread(self._deliver, prepared, message.to)
        except EmailNotSent as error:
            logger.warning("email to %s not sent: %s", masked(message.to), error.code)
            raise
        logger.info("email sent to %s", masked(message.to))

    def _prepared(self, message: Message) -> EmailMessage:
        assert self._settings is not None
        prepared = EmailMessage()
        prepared["From"] = self._settings.sender
        prepared["To"] = message.to
        prepared["Subject"] = message.subject
        prepared.set_content(message.text)
        prepared.add_alternative(message.html, subtype="html")
        return prepared

    def _deliver(self, prepared: EmailMessage, to: str) -> None:
        s = self._settings
        assert s is not None
        context = ssl.create_default_context(cafile=str(s.ca_file) if s.ca_file else None)
        smtp: smtplib.SMTP | None = None
        try:
            if s.tls == "implicit":
                smtp = smtplib.SMTP_SSL(s.host, s.port, timeout=self._timeout, context=context)
            else:
                smtp = smtplib.SMTP(s.host, s.port, timeout=self._timeout)
            # Debug output would echo the conversation, body included.
            smtp.set_debuglevel(0)
            if s.tls == "starttls":
                smtp.ehlo()
                if not smtp.has_extn("starttls"):
                    raise EmailNotSent("tls_unavailable")
                smtp.starttls(context=context)
                smtp.ehlo()
            smtp.login(s.username, s.password)
            smtp.send_message(prepared, from_addr=parseaddr(s.sender)[1], to_addrs=[to])
        except EmailNotSent:
            raise
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPNotSupportedError):
            # NotSupported here is login against a server that offers no AUTH.
            raise EmailNotSent("auth_failed") from None
        except smtplib.SMTPRecipientsRefused:
            raise EmailNotSent("recipient_refused") from None
        except (smtplib.SMTPSenderRefused, smtplib.SMTPDataError):
            raise EmailNotSent("message_refused") from None
        except ssl.SSLError:
            raise EmailNotSent("tls_unavailable") from None
        except TimeoutError:
            raise EmailNotSent("timeout") from None
        except (OSError, smtplib.SMTPException) as error:
            # smtplib reports a read that timed out as a lost connection.
            if isinstance(error.__context__, TimeoutError):
                raise EmailNotSent("timeout") from None
            raise EmailNotSent("connection_failed") from None
        finally:
            if smtp is not None:
                try:
                    smtp.quit()
                except (OSError, smtplib.SMTPException):
                    smtp.close()


__all__ = [
    "EmailNotSent",
    "EmailSettings",
    "MailDelivery",
    "MailNotConfigured",
    "MailState",
    "Mailer",
    "Message",
    "masked",
    "require_mail",
]
