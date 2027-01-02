# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The mails of the Control Plane, and the way every one of them goes.

`EmailService` builds the messages and hands them to the installation's one
mail service (`choice.py`: Resend or Amazon SES). No other module talks to a
mail service (`tests/test_mail_senders.py` holds the code to it).

No address, subject or link of a mail is ever logged. What somebody typed (the
name of a company or a person) goes into a mail through `typed.py` and in no
other way: a stranger may have chosen it.

The sign-in link of the welcome message is the User Portal's address, where
the installation has one (`app.composition.hooks.portal_public_url`);
without one the message carries no link.
"""

import logging
from html import escape
from typing import Optional

from app.composition.hooks import portal_public_url
from app.env_vars import BRUTOR_MAIL_SENDER, BRUTOR_RESEND_API_KEY
from app.services.email import choice
from app.services.email.port import Message, Sender, describe
from app.services.email.typed import LONGEST, LONGEST_NOTE, subject_line, typed, typed_html, username_html
from app.services.tenant import address

log = logging.getLogger("brutor-email")


class EmailService:
    """`sender`: another mail service than the installation's (a test's)."""

    def __init__(self, sender: Optional[Sender] = None, portal_url: str = ""):
        self.sender = sender or choice.sender()
        # Empty: the installation has no Portal to link to.
        self.portal_url = portal_url or portal_public_url() or ""
        self.enabled = self.sender is not None
        if not self.enabled:
            log.warning(f"EmailService: neither {BRUTOR_MAIL_SENDER.name} nor {BRUTOR_RESEND_API_KEY.name} is set — email disabled")

    async def _send(
        self, to_email: str, subject: str, html_body: str
    ) -> Optional[str]:
        """Send an email. Returns the mail service's message ID or None on failure."""
        try:
            return await self.deliver(to_email, subject, html_body)
        except Exception as e:
            log.error(f"Failed to send email: {describe(e)}")
            return None

    async def deliver(self, to_email: str, subject: str, html_body: str) -> Optional[str]:
        """Send an email and RAISE when it could not be sent
        (`MailOutcomeUnknown` when nobody can say whether it was); None when
        email is switched off, which is not a failure. For a mail whose loss
        must be seen (`app/services/mfa/notify.py`)."""
        if self.sender is None:
            log.info("Email skipped (disabled)")
            return None
        msg_id = await self.sender.send(Message(to_email, subject_line(subject), html_body))
        log.info(f"Email sent: id={msg_id}")
        return msg_id

    async def send_message(
        self, to_email: str, subject: str, html_body: str
    ) -> Optional[str]:
        """Send one message built elsewhere (an extension's own mail).
        Returns the mail service's message ID, or None when it was not sent."""
        return await self._send(to_email, subject, html_body)

    # ── Welcome email (admin-created end user) ─────────────────────

    async def send_welcome_email(
        self,
        to_email: str,
        username: str,
        display_name: str,
        tenant_name: str,
        tenant_id: str,
    ) -> Optional[str]:
        """Send a welcome email to a newly admin-created end user.

        SECURITY: the email NEVER contains the plaintext password. The
        creating administrator sets the password and shares it with the user
        over a secure out-of-band channel. Emailing credentials in cleartext
        is a compliance anti-pattern (email is not a secure transport) — this
        message only confirms the account and links to the portal.
        """
        own = address.public_url(tenant_id, address.PORTAL)
        login_url = own or (f"{self.portal_url}?tenant={tenant_id}" if self.portal_url else "")
        subject = f"Welcome to {typed(tenant_name)} — Brutor AI Platform"
        html = self._build_welcome_html(
            typed_html(display_name or username), username_html(username), typed_html(tenant_name),
            escape(login_url, quote=True),
        )
        return await self._send(to_email, subject, html)

    def _build_welcome_html(
        self,
        name: str,
        username: str,
        tenant_name: str,
        login_url: str,
    ) -> str:
        """All four as HTML."""
        # The button is there when there is a Portal to open.
        portal_button = f"""\
              <table cellpadding="0" cellspacing="0" style="margin:0 auto 24px;">
                <tr>
                  <td align="center" style="background:#1bb5e8;border-radius:8px;">
                    <a href="{login_url}"
                       style="display:inline-block;padding:14px 32px;font-size:15px;font-weight:600;color:#ffffff;text-decoration:none;">
                      Open User Portal
                    </a>
                  </td>
                </tr>
              </table>
""" if login_url else ""
        return f"""\
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="margin:0;padding:0;background:#f8f9fb;font-family:Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f9fb;padding:40px 20px;">
    <tr>
      <td align="center">
        <table width="560" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:12px;border:1px solid #e8e9ea;border-left:3px solid #1bb5e8;overflow:hidden;">
          <tr>
            <td style="padding:36px 40px 0 40px;">
              <h1 style="margin:0;font-size:22px;font-weight:700;color:#000000;">
                Brutor AI Platform
              </h1>
            </td>
          </tr>
          <tr>
            <td style="padding:24px 40px;">
              <p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#4a4b4c;">
                Hi {name},
              </p>
              <p style="margin:0 0 24px;font-size:15px;line-height:1.6;color:#4a4b4c;">
                You've been added to <strong>{tenant_name}</strong> on the Brutor AI Platform.
                Your administrator will share your initial password with you
                separately — for your security we never send passwords by email.
              </p>
{portal_button}              <table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f9fb;border-radius:8px;padding:16px;margin-bottom:24px;">
                <tr>
                  <td style="font-size:13px;font-weight:600;color:#000000;padding-bottom:8px;">
                    Your username:
                  </td>
                </tr>
                <tr>
                  <td style="font-size:14px;color:#4a4b4c;line-height:1.8;font-family:monospace;">
                    Username: {username}
                  </td>
                </tr>
              </table>
              <p style="margin:0;font-size:13px;line-height:1.5;color:#717273;">
                Your administrator will provide your initial password separately.
                Please change it after your first login for security.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:0 40px 24px;">
              <table width="100%" cellpadding="0" cellspacing="0" style="border-top:1px solid #e8e9ea;padding-top:20px;">
                <tr>
                  <td style="font-size:13px;font-weight:600;color:#000000;padding-bottom:12px;">
                    Getting started:
                  </td>
                </tr>
                <tr>
                  <td style="font-size:13px;color:#4a4b4c;line-height:2.0;">
                    1. Log in to the User Portal with your username and the password your administrator provides<br>
                    2. Change your password from Profile &rarr; Account<br>
                    3. Start a chat conversation with AI models<br>
                    4. Connect to MCP servers for tool access
                  </td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:20px 40px;background:#f8f9fb;border-top:1px solid #e8e9ea;">
              <p style="margin:0;font-size:12px;color:#717273;text-align:center;">
                Brutor AI &mdash; Intelligent AI Governance
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    # ── Security notices about an administrator's own account ─────

    #: The notices `security_notice` sends: subject and the sentence.
    SECURITY_NOTICES = {
        "password_changed": (
            "Your Password Was Changed",
            "The password of your account was <strong>changed</strong>.",
        ),
        "address_changed": (
            "The E-Mail Address of Your Account Was Changed",
            "The e-mail address of your account was <strong>changed</strong>. This address gets no more mails "
            "about it. If that is not right, tell another administrator of your company now.",
        ),
        "2fa_enabled": (
            "Two-Factor Authentication Enabled",
            "Two-factor authentication has been <strong>enabled</strong> on your account. "
            "You will now need your authenticator app to sign in.",
        ),
        "2fa_disabled": (
            "Two-Factor Authentication Disabled",
            "Two-factor authentication has been <strong>disabled</strong> on your account.",
        ),
        "2fa_reset": (
            "Two-Factor Authentication Reset",
            "Two-factor authentication on your account has been <strong>reset</strong> by an "
            "administrator. Set it up again the next time you sign in.",
        ),
        "passkey_added": (
            "A Passkey Was Added",
            "A passkey was <strong>added</strong> to your account. It signs you in from now on. Its name:",
        ),
        "passkey_removed": (
            "A Passkey Was Removed",
            "A passkey was <strong>removed</strong> from your account, and your other sessions were ended. Its name:",
        ),
        "passkey_refused": (
            "A Passkey Was Refused",
            "We <strong>refused</strong> one of your passkeys: its count of uses does not fit, so it may have been "
            "copied. Remove it and add a new one. Its name:",
        ),
        "passkeys_only_on": (
            "Passkeys Only",
            "From now on the administrators of your organization use <strong>passkeys only</strong>.",
        ),
        "passkeys_only_off": (
            "Authenticator Apps Are Accepted Again",
            "The administrators of your organization may use authenticator apps again, beside passkeys.",
        ),
        "second_factor_policy_loosened": (
            "Your Organization Asks Less at Sign-in",
            "The two-factor policy of your organization was made <strong>less strict</strong>.",
        ),
        "recovery_code_used": (
            "A Recovery Code Was Used",
            "A recovery code was used to sign in to your account.",
        ),
        "recovery_codes_regenerated": (
            "New Recovery Codes",
            "New recovery codes were made for your account; the old ones no longer work.",
        ),
    }

    #: Those whose detail is a sentence of ours, with the names in it held already; elsewhere it is a name.
    SENTENCES = frozenset({"address_changed"})

    async def security_notice(self, to_email: str, name: str, kind: str, detail: str = "") -> Optional[str]:
        """Tell an administrator what just happened to the password or the
        second factor of their account. RAISES when the message could not be sent."""
        subject, sentence = self.SECURITY_NOTICES[kind]
        extra = f'<p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#4a4b4c;">{typed_html(detail, longest=LONGEST_NOTE if kind in self.SENTENCES else LONGEST)}</p>' if detail else ""
        html = f"""\
<!DOCTYPE html>
<html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#f8f9fb;font-family:Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f9fb;padding:40px 20px;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:12px;border:1px solid #e8e9ea;border-left:3px solid #1bb5e8;overflow:hidden;">
        <tr><td style="padding:36px 40px 0 40px;">
          <h1 style="margin:0;font-size:22px;font-weight:700;color:#000000;">Brutor AI Platform</h1>
        </td></tr>
        <tr><td style="padding:24px 40px;">
          <p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#4a4b4c;">Hi {typed_html(name)},</p>
          <p style="margin:0 0 16px;font-size:15px;line-height:1.6;color:#4a4b4c;">{sentence}</p>
          {extra}
          <p style="margin:0;font-size:13px;line-height:1.5;color:#717273;">
            If this was not you, contact your administrator immediately.
          </p>
        </td></tr>
        <tr><td style="padding:20px 40px;background:#f8f9fb;border-top:1px solid #e8e9ea;">
          <p style="margin:0;font-size:12px;color:#717273;text-align:center;">Brutor AI &mdash; Intelligent AI Governance</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
        return await self.deliver(to_email, f"{subject} — Brutor AI", html)
