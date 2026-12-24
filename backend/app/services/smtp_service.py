import logging
import re
import smtplib
from email.mime.image import MIMEImage
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import make_msgid, parseaddr
from datetime import datetime
from typing import List, Optional

from .. import stored_texts
from ..config import settings
from .mail_tls import mail_tls_context, certificate_error_hint

logger = logging.getLogger(__name__)

SMTP_TIMEOUT = 30

_ADDRESS = re.compile(r'^[^@\s,;<>"]+@[^@\s,;<>"]+\.[^@\s,;<>".]+$')


def split_addresses(value: Optional[str]) -> List[str]:
    return [part for part in re.split(r'[,;\s]+', value or '') if part]


def invalid_addresses(value: Optional[str]) -> List[str]:
    return [part for part in split_addresses(value) if not _ADDRESS.match(part)]


def parse_recipients(value: Optional[str]) -> List[str]:
    seen, recipients = set(), []
    for part in split_addresses(value):
        if _ADDRESS.match(part) and part.lower() not in seen:
            seen.add(part.lower())
            recipients.append(part)
    return recipients


def _message_id(sender: str) -> str:
    return make_msgid(domain=parseaddr(sender or '')[1].partition('@')[2] or None)


def build_message(sender: str, recipient: str, subject: str, text_content: str,
                  html_content: Optional[str] = None) -> MIMEMultipart:
    from .email_layout import APP_ICON_CID, app_icon

    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = sender
    msg['To'] = recipient
    msg['Message-ID'] = _message_id(sender)
    msg['Auto-Submitted'] = 'auto-generated'

    msg.attach(MIMEText(text_content, 'plain', 'utf-8'))
    if html_content:
        html_part = MIMEText(html_content, 'html', 'utf-8')
        icon = app_icon() if f'cid:{APP_ICON_CID}' in html_content else None
        if icon:
            related = MIMEMultipart('related')
            related.attach(html_part)
            image = MIMEImage(icon, 'png')
            image.add_header('Content-ID', f'<{APP_ICON_CID}>')
            image.add_header('Content-Disposition', 'inline', filename='app-icon.png')
            related.attach(image)
            msg.attach(related)
        else:
            msg.attach(html_part)
    return msg


class SmtpService:
    
    def __init__(self):
        self.host = settings.smtp_host
        self.port = settings.smtp_port
        self.use_tls = settings.smtp_use_tls
        self.use_ssl = settings.smtp_use_ssl
        self.user = settings.smtp_user
        self.password = settings.smtp_password
        self.relay_mode = settings.smtp_relay_mode
        self.from_address = settings.smtp_from or settings.smtp_user
    
    def is_configured(self) -> bool:
        return settings.notification_smtp_configured
    
    def send_email(
        self,
        recipient: str,
        subject: str,
        text_content: str,
        html_content: Optional[str] = None
    ) -> bool:
        if not self.is_configured():
            logger.warning("SMTP not configured, skipping email")
            return False
        
        recipients = parse_recipients(recipient)
        skipped = invalid_addresses(recipient)
        if skipped:
            logger.warning("Skipping invalid recipient address(es): %s", ", ".join(skipped))
        if not recipients:
            logger.warning("No recipient email provided, skipping email")
            return False

        try:
            msg = build_message(self.from_address, ", ".join(recipients), subject, text_content, html_content)
            msg['Date'] = datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S +0000')

            implicit_tls = self.use_ssl or self.port == 465
            if implicit_tls:
                context = mail_tls_context(self.host, settings.smtp_verify_ssl, "SMTP_VERIFY_SSL")
                server = smtplib.SMTP_SSL(self.host, self.port, timeout=SMTP_TIMEOUT, context=context)
            else:
                server = smtplib.SMTP(self.host, self.port, timeout=SMTP_TIMEOUT)
            try:
                if self.use_tls and not implicit_tls:
                    server.starttls(context=mail_tls_context(self.host, settings.smtp_verify_ssl, "SMTP_VERIFY_SSL"))
                if not self.relay_mode:
                    server.login(self.user, self.password)
                refused = server.sendmail(self.from_address, recipients, msg.as_string())
                try:
                    server.quit()
                except (smtplib.SMTPException, OSError) as e:
                    logger.debug(f"The mail server accepted the email and did not answer the goodbye: {e}")
            finally:
                server.close()
            if refused:
                logger.warning("The mail server refused recipient address(es): %s", ", ".join(refused))

            logger.info(f"Email sent successfully to {', '.join(recipients)}: {subject}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send email: {stored_texts.english(certificate_error_hint(e, 'SMTP_VERIFY_SSL')) or e}")
            return False


def get_notification_email(module_specific: Optional[str] = None) -> str:
    if module_specific:
        return module_specific
    return settings.admin_email


def send_notification_email(
    recipient: str,
    subject: str,
    text_content: str,
    html_content: Optional[str] = None
) -> bool:
    service = SmtpService()
    
    if not service.is_configured():
        logger.info("SMTP not configured, skipping notification")
        return False
    
    return service.send_email(recipient, subject, text_content, html_content)