import re

import pytest

from app.services.smtp_service import build_message


@pytest.mark.parametrize('sender', ['alerts@example.com', 'Alerts <alerts@example.com>'])
def test_an_email_names_itself_in_the_sender_domain_and_says_it_is_automatic(sender):
    first = build_message(sender, 'a@example.com', 'S', 'text', '<p>x</p>')
    second = build_message(sender, 'a@example.com', 'S', 'text', '<p>x</p>')
    assert re.fullmatch(r'<[^<>@\s]+@example\.com>', first['Message-ID'])
    assert first['Message-ID'] != second['Message-ID']
    assert first['Auto-Submitted'] == 'auto-generated'


@pytest.mark.parametrize('sender', ['relay-user', '', None])
def test_a_sender_without_a_domain_gets_a_message_id_in_the_host_name(sender, monkeypatch):
    monkeypatch.setattr('socket.getfqdn', lambda: 'mail.example.com')
    message = build_message(sender, 'a@example.com', 'S', 'text')
    assert re.fullmatch(r'<[^<>@\s]+@mail\.example\.com>', message['Message-ID'])
