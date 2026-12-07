import os
import smtplib
from email.message import EmailMessage
import asyncio
import httpx
from dotenv import load_dotenv

load_dotenv()

from app.core.logger import logger

def _send_email_smtp_sync(to_email: str, subject: str, body: str, html_body: str | None = None):
    """Fallback SMTP delivery with explicit timeout (for local development)."""
    sender_email = os.getenv("SMTP_EMAIL")
    sender_password = os.getenv("SMTP_PASSWORD")
    
    if not sender_email or not sender_password:
        logger.warning("Skipping email: No SMTP credentials configured.")
        return

    msg = EmailMessage()
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    msg["Subject"] = subject
    msg["From"] = sender_email
    msg["To"] = to_email

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as server:
            server.login(sender_email, sender_password)
            server.send_message(msg)
        logger.info(f"Email delivered to {to_email} via SMTP")
    except Exception as e:
        logger.error(f"Failed to send email via SMTP to {to_email}: {e}")

async def send_email(to_email: str, subject: str, body: str, html_body: str | None = None):
    """
    Sends transactional emails via Brevo HTTPS API (primary) or SMTP fallback.
    """
    # 1. Brevo HTTPS API (Primary for cloud production)
    brevo_api_key = os.getenv("BREVO_API_KEY")
    if brevo_api_key:
        sender_email = os.getenv("BREVO_SENDER_EMAIL", os.getenv("SMTP_EMAIL"))
        if not sender_email:
            logger.warning("Brevo configured without BREVO_SENDER_EMAIL. Set your verified email.")
            return

        payload = {
            "sender": {"name": "UptimeSentinel", "email": sender_email.strip()},
            "to": [{"email": to_email}],
            "subject": subject,
            "textContent": body
        }
        if html_body:
            payload["htmlContent"] = html_body
        headers = {
            "api-key": brevo_api_key.strip(),
            "Content-Type": "application/json"
        }
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post("https://api.brevo.com/v3/smtp/email", json=payload, headers=headers)
                if response.status_code in (200, 201):
                    logger.info(f"Email successfully dispatched to {to_email} via Brevo HTTPS API")
                else:
                    logger.error(f"Brevo HTTPS email failed ({response.status_code}): {response.text}")
        except Exception as e:
            logger.error(f"Brevo HTTPS email error to {to_email}: {e}")
        return

    # 2. Fallback to local SMTP if configured
    if os.getenv("SMTP_EMAIL") and os.getenv("SMTP_PASSWORD"):
        await asyncio.to_thread(_send_email_smtp_sync, to_email, subject, body, html_body)
    else:
        logger.warning("Skipping email: Neither BREVO_API_KEY nor SMTP credentials configured.")

async def send_alert_email(to_email: str, subject: str, body: str):
    """
    Sends alert emails.
    1. Brevo HTTPS API (Port 443): Free, 300 emails/day to ANY recipient without owning a custom domain.
       Bypasses cloud provider SMTP blocks (Render free tier blocks ports 25, 465, 587).
    2. SMTP Fallback: For local development or servers with unblocked SMTP ports.
    """
    await send_email(to_email, subject, body)

async def send_password_reset_email(to_email: str, reset_url: str):
    """Sends a password reset email containing a short-lived reset link."""
    subject = "Reset your UptimeSentinel password"
    body = (
        "We received a request to reset the password for your UptimeSentinel account.\n\n"
        f"Reset your password using the link below (valid for 15 minutes):\n{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email."
    )
    html_body = (
        "<div style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; "
        "max-width: 520px; margin: 0 auto; padding: 24px; background: #0f172a; color: #e2e8f0; "
        "border-radius: 16px; border: 1px solid #1e293b;\">"
        "<h2 style=\"margin: 0 0 12px; color: #ffffff; font-size: 20px;\">Reset your password</h2>"
        "<p style=\"margin: 0 0 20px; color: #94a3b8; font-size: 14px; line-height: 1.6;\">"
        "We received a request to reset the password for your UptimeSentinel account. "
        "This link will expire in <strong>15 minutes</strong> and can only be used once.</p>"
        f"<a href=\"{reset_url}\" style=\"display: inline-block; padding: 12px 22px; "
        "background: #2563eb; color: #ffffff; text-decoration: none; font-weight: 600; "
        "font-size: 14px; border-radius: 10px;\">Reset Password</a>"
        "<p style=\"margin: 20px 0 8px; color: #64748b; font-size: 12px;\">"
        "Or copy and paste this URL into your browser:</p>"
        f"<p style=\"margin: 0 0 20px; word-break: break-all; color: #60a5fa; font-size: 12px;\">{reset_url}</p>"
        "<p style=\"margin: 0; color: #64748b; font-size: 12px;\">"
        "If you did not request a password reset, you can safely ignore this email.</p>"
        "</div>"
    )
    await send_email(to_email, subject, body, html_body=html_body)