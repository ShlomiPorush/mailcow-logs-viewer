from datetime import datetime, timedelta

from app.models import MessageCorrelation
from app.scheduler import _leg_for_dovecot_event

RCPT = 'user@example.test'
T0 = datetime(2026, 9, 29, 10, 32, 6)


def _leg(key, status, started, recipient=RCPT):
    return MessageCorrelation(correlation_key=key, recipient=recipient, final_status=status, first_seen=started)


def test_the_released_leg_gets_the_store_not_the_rejected_one():
    rejected = _leg('rejected', 'rejected', T0)
    released = _leg('released', 'delivered', T0 + timedelta(seconds=28))
    event = {'recipient': RCPT, 'time': T0 + timedelta(seconds=28)}
    assert _leg_for_dovecot_event([rejected, released], event) is released
    assert _leg_for_dovecot_event([released, rejected], event) is released


def test_a_leg_still_without_a_final_status_can_take_the_store():
    rejected = _leg('rejected', 'rejected', T0)
    released = _leg('released', None, T0 + timedelta(seconds=28))
    event = {'recipient': RCPT, 'time': T0 + timedelta(seconds=29)}
    assert _leg_for_dovecot_event([rejected, released], event) is released


def test_two_deliveries_to_one_mailbox_each_get_their_own_line():
    first = _leg('first', 'delivered', T0)
    second = _leg('second', 'delivered', T0 + timedelta(minutes=10))
    assert _leg_for_dovecot_event([first, second], {'recipient': RCPT, 'time': T0 + timedelta(seconds=2)}) is first
    assert _leg_for_dovecot_event([first, second], {'recipient': RCPT, 'time': T0 + timedelta(minutes=10, seconds=2)}) is second


def test_a_single_matching_leg_is_used_as_before():
    only = _leg('only', 'rejected', T0)
    other = _leg('other', 'delivered', T0, recipient='other@example.test')
    assert _leg_for_dovecot_event([only, other], {'recipient': RCPT, 'time': T0}) is only


def test_no_recipient_and_several_legs_is_still_not_guessed():
    legs = [_leg('a', 'delivered', T0), _leg('b', 'delivered', T0, recipient='other@example.test')]
    assert _leg_for_dovecot_event(legs, {'recipient': '', 'time': T0}) is None


def test_two_copies_in_one_second_each_get_the_line_their_lmtp_reply_names():
    first = _leg('first', 'delivered', T0)
    second = _leg('second', 'delivered', T0 + timedelta(seconds=1))
    sessions = {'first': {RCPT: {'SessFirst'}}, 'second': {RCPT: {'SessSecond'}}}
    at = T0 + timedelta(seconds=2)
    for legs in ([first, second], [second, first]):
        assert _leg_for_dovecot_event(legs, {'recipient': RCPT, 'time': at, 'session': 'SessFirst'}, sessions) is first
        assert _leg_for_dovecot_event(legs, {'recipient': RCPT, 'time': at, 'session': 'SessSecond'}, sessions) is second


def test_a_session_no_lmtp_reply_names_falls_back_to_the_time():
    first = _leg('first', 'delivered', T0)
    second = _leg('second', 'delivered', T0 + timedelta(minutes=10))
    event = {'recipient': RCPT, 'time': T0 + timedelta(seconds=2), 'session': 'SessUnknown'}
    assert _leg_for_dovecot_event([first, second], event, {'second': {RCPT: {'SessSecond'}}}) is first


def test_a_copy_sent_through_an_alias_gets_the_line_its_lmtp_reply_names():
    direct = _leg('direct', 'delivered', T0)
    through_alias = _leg('alias', 'delivered', T0 + timedelta(seconds=1), recipient='team@example.test')
    sessions = {'direct': {RCPT: {'SessDirect'}}, 'alias': {RCPT: {'SessAlias'}}}
    event = {'recipient': RCPT, 'time': T0 + timedelta(seconds=2), 'session': 'SessAlias'}
    assert _leg_for_dovecot_event([direct, through_alias], event, sessions) is through_alias


def test_a_line_without_a_session_keeps_the_time_rule_after_a_quarantine_release():
    rejected = _leg('rejected', 'rejected', T0)
    released = _leg('released', 'delivered', T0 + timedelta(seconds=28))
    event = {'recipient': RCPT, 'time': T0 + timedelta(seconds=29)}
    assert _leg_for_dovecot_event([rejected, released], event, {'released': {RCPT: {'SessReleased'}}}) is released
