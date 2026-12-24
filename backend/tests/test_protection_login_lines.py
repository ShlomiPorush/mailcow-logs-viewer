import uuid
from datetime import datetime, timedelta

import pytest

from app import stored_texts
from test_protection_rules import (  # noqa: F401
    DOMAIN, MARKER, SPRAY_IP, TRAP_IP, TYPO_IP, _context, _fail, _hits, _rules, db,
)


@pytest.fixture()
def raw(db):
    from app.models import RawServiceLog
    yield
    db.query(RawServiceLog).filter(RawServiceLog.message_hash.like(f'{MARKER}%')).delete(synchronize_session=False)
    db.commit()


def _postfix(session, message, program='postfix/smtpd', minutes_ago=60):
    from app.models import PostfixLog
    session.add(PostfixLog(time=datetime.utcnow() - timedelta(minutes=minutes_ago), queue_id=MARKER[:20],
                           program=program, message=message))
    session.commit()


def _dovecot(session, message, minutes_ago=60):
    from app.models import RawServiceLog
    session.add(RawServiceLog(service='dovecot', time=datetime.utcnow() - timedelta(minutes=minutes_ago),
                              message_hash=f'{MARKER}-{uuid.uuid4().hex}',
                              raw_data={'program': 'dovecot', 'priority': 'info', 'message': message}))
    session.commit()


def _three_unknown(session, ip):
    _rules(session, unknown_accounts={'enabled': True, 'threshold': 3, 'window_minutes': 60})
    for name in ('inof', 'ifno', 'nifo'):
        _fail(session, ip, name)


def _caught(session):
    return [(h.ip, h.rule) for h in _hits(session)]


def test_a_rejected_command_naming_its_own_address_does_not_exempt_it(db):
    from app.services import protection_rules
    _postfix(db, f'warning: non-SMTP command from unknown[{SPRAY_IP}]: GET / client=x[{SPRAY_IP}], '
                 f'sasl_method=PLAIN, sasl_username=info@{DOMAIN}')
    _three_unknown(db, SPRAY_IP)
    protection_rules.evaluate(db, _context())
    assert _caught(db) == [(SPRAY_IP, 'unknown_accounts')]


def test_a_rejected_command_naming_another_address_does_not_exempt_that_one(db):
    from app.services import protection_rules
    _postfix(db, f'warning: non-SMTP command from unknown[{TRAP_IP}]: POST / {MARKER[:10]}: '
                 f'client=unknown[{SPRAY_IP}], sasl_method=PLAIN, sasl_username=info@{DOMAIN}')
    _three_unknown(db, SPRAY_IP)
    protection_rules.evaluate(db, _context())
    assert _caught(db) == [(SPRAY_IP, 'unknown_accounts')]


def test_a_failed_imap_login_whose_user_name_looks_like_a_login_does_not_exempt(db, raw):
    from app.services import protection_rules
    _dovecot(db, f'imap-login: Disconnected (auth failed, 1 attempts in 2 secs): '
                 f'user=<Login: user=<info@{DOMAIN}>, rip={SPRAY_IP},>, method=PLAIN, rip={TRAP_IP}, '
                 f'lip=172.22.1.250, TLS')
    _three_unknown(db, SPRAY_IP)
    protection_rules.evaluate(db, _context())
    assert _caught(db) == [(SPRAY_IP, 'unknown_accounts')]


def test_a_rejected_command_does_not_raise_a_breach_alert(db):
    from app.services import protection_rules
    _rules(db, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': False})
    protection_rules.evaluate(db, _context())
    for _ in range(3):
        _fail(db, SPRAY_IP, f'info@{DOMAIN}', minutes_ago=10)
    _postfix(db, f'warning: non-SMTP command from unknown[{TRAP_IP}]: GET / {MARKER[:10]}: '
                 f'client=unknown[{SPRAY_IP}], sasl_method=LOGIN, sasl_username=info@{DOMAIN}', minutes_ago=0)
    protection_rules.evaluate(db, _context())
    assert _hits(db) == []


def test_a_failed_imap_login_does_not_raise_a_breach_alert(db, raw):
    from app.services import protection_rules
    from app.services.protection_rules import ProtectionContext
    context = ProtectionContext(raw_logs=True)
    _rules(db, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': False})
    protection_rules.evaluate(db, context)
    for _ in range(3):
        _fail(db, SPRAY_IP, f'info@{DOMAIN}', minutes_ago=10)
    _dovecot(db, f'imap-login: Disconnected (auth failed, 1 attempts in 2 secs): '
                 f'user=<Login: user=<info@{DOMAIN}>, rip={SPRAY_IP},>, method=PLAIN, rip={TRAP_IP}, '
                 f'lip=172.22.1.250, TLS', minutes_ago=0)
    protection_rules.evaluate(db, context)
    assert _hits(db) == []


@pytest.fixture()
def located(monkeypatch):
    from app.services import geoip_service
    places = {SPRAY_IP: ('US', 'United States'), TYPO_IP: ('IL', 'Israel'), TRAP_IP: ('US', 'United States')}
    monkeypatch.setattr(geoip_service, 'lookup_ip', lambda ip: dict(
        zip(('country_code', 'country_name'), places.get(ip, (None, None))), city=None, asn=None, asn_org=None))


def _login(session, ip, minutes_ago=0):
    _postfix(session, f'4Fq2Lk7Xz: client=unknown[{ip}]:52814, sasl_method=PLAIN, sasl_username=info@{DOMAIN}',
             program='postfix/submission/smtpd', minutes_ago=minutes_ago)


def test_a_breach_alert_after_failed_tries_names_the_country_of_the_login(db, located):
    from app.services import protection_rules
    from app.services.protection_rules import ProtectionContext
    context = ProtectionContext(geoip=True)
    _rules(db, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': False})
    protection_rules.evaluate(db, context)
    for _ in range(3):
        _fail(db, SPRAY_IP, f'info@{DOMAIN}', minutes_ago=10)
    _login(db, SPRAY_IP)
    protection_rules.evaluate(db, context)
    assert [(h.rule, h.country_code, h.country_name) for h in _hits(db)] == [('breach', 'US', 'United States')]


def test_a_breach_alert_for_a_new_country_names_that_country(db, located):
    from app.services import protection_rules
    from app.services.protection_rules import ProtectionContext
    context = ProtectionContext(geoip=True)
    _rules(db, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': True})
    protection_rules.evaluate(db, context)
    _login(db, TYPO_IP, minutes_ago=24 * 60)
    _login(db, SPRAY_IP)
    protection_rules.evaluate(db, context)
    hits = _hits(db)
    assert [(h.ip, h.rule, h.country_code, h.country_name) for h in hits] == [
        (SPRAY_IP, 'breach', 'US', 'United States')]
    assert 'logged in from US' in stored_texts.english(stored_texts.stored(hits[0].reason))


def _new_country_rules(session, context):
    from app.services import protection_rules
    _rules(session, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': True})
    protection_rules.evaluate(session, context)


def test_a_login_from_an_address_the_mailbox_used_before_is_not_a_new_country(db, located):
    from app.services import protection_rules
    from app.services.protection_rules import ProtectionContext
    context = ProtectionContext(geoip=True)
    _new_country_rules(db, context)
    _login(db, TYPO_IP, minutes_ago=48 * 60)
    _login(db, SPRAY_IP, minutes_ago=24 * 60)
    _login(db, TYPO_IP)
    protection_rules.evaluate(db, context)
    assert [(h.ip, h.rule) for h in _hits(db)] == [(SPRAY_IP, 'breach')]


def test_an_imap_login_counts_as_a_country_the_mailbox_used(db, raw, located):
    from app.services import protection_rules
    from app.services.protection_rules import ProtectionContext
    context = ProtectionContext(geoip=True, raw_logs=True)
    _new_country_rules(db, context)
    _login(db, TYPO_IP, minutes_ago=48 * 60)
    _dovecot(db, f'imap-login: Login: user=<Info@{DOMAIN}>, method=PLAIN, rip={TRAP_IP}, lip=172.22.1.250, '
                 f'mpid=4242, TLS, session=<AbCdEf>', minutes_ago=24 * 60)
    _login(db, SPRAY_IP)
    protection_rules.evaluate(db, context)
    assert [(h.ip, h.rule) for h in _hits(db)] == [(TRAP_IP, 'breach')]


def _more_attempts(session, ip, left, minutes_ago):
    from app.models import NetfilterLog
    session.add(NetfilterLog(time=datetime.utcnow() - timedelta(minutes=minutes_ago), priority=MARKER, ip=ip,
                             action='warning', attempts_left=left,
                             message=f'{left} more attempts in the next 600 seconds until {ip}/32 is banned'))
    session.commit()


def _probe(session, ip, minutes_ago):
    from app.models import NetfilterLog
    session.add(NetfilterLog(time=datetime.utcnow() - timedelta(minutes=minutes_ago), priority=MARKER, ip=ip,
                             rule_id=4, action='warning',
                             message=f'{ip} matched rule id 4 (warning: non-SMTP command from unknown[{ip}]: '
                                     f'SASL LOGIN authentication failed)'))
    session.commit()


def _failed_tries_rules(session):
    from app.services import protection_rules
    _rules(session, breach={'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': False})
    protection_rules.evaluate(session, _context())


def test_each_failed_try_counts_once(db):
    from app.services import protection_rules
    _failed_tries_rules(db)
    for left in (7, 6):
        _fail(db, SPRAY_IP, f'info@{DOMAIN}', minutes_ago=10)
        _more_attempts(db, SPRAY_IP, left, minutes_ago=10)
    _login(db, SPRAY_IP)
    protection_rules.evaluate(db, _context())
    assert _hits(db) == []


def test_smtp_probes_are_not_failed_tries(db):
    from app.services import protection_rules
    _failed_tries_rules(db)
    for _ in range(3):
        _probe(db, SPRAY_IP, minutes_ago=10)
    _login(db, SPRAY_IP)
    protection_rules.evaluate(db, _context())
    assert _hits(db) == []


def test_a_real_imap_login_exempts_the_address(db, raw):
    from app.services import protection_rules
    _dovecot(db, f'imap-login: Login: user=<info@{DOMAIN}>, method=PLAIN, rip={TYPO_IP}, lip=172.22.1.250, '
                 f'mpid=4242, TLS, session=<AbCdEf>')
    _three_unknown(db, TYPO_IP)
    protection_rules.evaluate(db, _context())
    assert _hits(db) == []


def test_a_real_login_behind_many_lines_that_only_look_like_one_still_counts(db):
    from app.models import PostfixLog
    from app.services import protection_rules
    since = datetime.utcnow() - timedelta(hours=3)
    db.bulk_save_objects([PostfixLog(
        time=since, queue_id=MARKER[:20], program='postfix/smtpd',
        message=f'warning: non-SMTP command from unknown[{TYPO_IP}]: GET / client=x[{TYPO_IP}], '
                f'sasl_method=PLAIN, sasl_username=n{n}@{DOMAIN}') for n in range(1200)])
    db.commit()
    _postfix(db, f'4Fq2Lk7Xz: client=unknown[{TYPO_IP}]:52814, sasl_method=PLAIN, sasl_username=info@{DOMAIN}',
             program='postfix/submission/smtpd')
    _three_unknown(db, TYPO_IP)
    protection_rules.evaluate(db, _context())
    assert _hits(db) == []


@pytest.mark.parametrize('program,message,expected', [
    ('postfix/smtpd', 'ABC123DEF: client=unknown[192.0.2.7], sasl_method=PLAIN, sasl_username=a@example.com',
     ('192.0.2.7', 'a@example.com')),
    ('postfix/submission/smtpd', '4Xb9Kq1zTz: client=mail.example.com[2001:db8::7]:5870, sasl_method=LOGIN, '
     'sasl_username=A@Example.com, sasl_sender=b@example.com', ('2001:db8::7', 'a@example.com')),
    ('postfix/smtps/smtpd', 'ABC123DEF: client=unknown[IPv6:2001:db8::8], sasl_method=PLAIN, sasl_username=a@example.com',
     ('2001:db8::8', 'a@example.com')),
    ('postfix/smtpd', 'warning: non-SMTP command from unknown[192.0.2.9]: GET / ABC: client=x[192.0.2.7], '
     'sasl_method=PLAIN, sasl_username=a@example.com', None),
    ('postfix/cleanup', 'ABC123DEF: client=unknown[192.0.2.7], sasl_method=PLAIN, sasl_username=a@example.com', None),
    ('postfix/smtpd', 'ABC123DEF: client=unknown[192.0.2.7]', None),
])
def test_an_smtp_login_line_is_read_only_in_the_shape_smtpd_writes_it(program, message, expected):
    from app.services.protection_rules import postfix_login
    assert postfix_login(program, message) == expected


@pytest.mark.parametrize('message,expected', [
    ('imap-login: Login: user=<a@example.com>, method=PLAIN, rip=192.0.2.7, lip=172.22.1.250, mpid=1, TLS, '
     'session=<x>', ('192.0.2.7', 'a@example.com')),
    ('dovecot: pop3-login: Login: user=<A@example.com>, method=PLAIN, rip=2001:db8::7, lip=2001:db8::1, mpid=2, '
     'TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits)', ('2001:db8::7', 'a@example.com')),
    ('imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<Login: user=<a@example.com>, '
     'rip=192.0.2.7,>, method=PLAIN, rip=192.0.2.9, lip=172.22.1.250, TLS', None),
    ('imap(a@example.com)<1><x>: Login: user=<a@example.com>, method=PLAIN, rip=192.0.2.7,', None),
])
def test_an_imap_login_line_is_read_only_in_the_shape_dovecot_writes_it(message, expected):
    from app.services.protection_rules import _dovecot_login
    assert _dovecot_login(message) == expected


BREACH = {'enabled': True, 'failures': 3, 'window_minutes': 60, 'new_country': False}


def _login_as(session, ip, name, minutes_ago=0):
    _postfix(session, f'4Fq2Lk7Xz: client=unknown[{ip}]:52814, sasl_method=PLAIN, sasl_username={name}@{DOMAIN}',
             program='postfix/submission/smtpd', minutes_ago=minutes_ago)


def _breached(session):
    return sorted((tuple(h.usernames), h.status) for h in _hits(session) if h.rule == 'breach')


@pytest.fixture()
def guessed(db):
    from app.services import protection_rules
    _rules(db, breach=BREACH)
    protection_rules.evaluate(db, _context())
    for name in ('info', 'sales', 'office'):
        _fail(db, SPRAY_IP, f'{name}@{DOMAIN}', minutes_ago=10)
    return db


def _evaluate(session):
    from app.services import protection_rules
    session.commit()
    return protection_rules.evaluate(session, _context())


def test_every_mailbox_that_logs_in_from_a_guessing_address_gets_its_own_alert(guessed):
    _login_as(guessed, SPRAY_IP, 'info')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'info@{DOMAIN}']]
    _login_as(guessed, SPRAY_IP, 'sales')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'sales@{DOMAIN}']]
    assert _breached(guessed) == [((f'info@{DOMAIN}',), 'alert'), ((f'sales@{DOMAIN}',), 'alert')]


def test_two_logins_of_one_mailbox_in_one_run_are_one_alert(guessed):
    _login_as(guessed, SPRAY_IP, 'info')
    _login_as(guessed, SPRAY_IP, 'info')
    assert len(_evaluate(guessed)) == 1
    assert [h.attempts for h in _hits(guessed)] == [2]


def test_dismissing_one_mailbox_does_not_silence_another_at_the_same_address(guessed):
    _login_as(guessed, SPRAY_IP, 'info')
    hit, = _evaluate(guessed)
    hit.status, hit.ended_at = 'dismissed', datetime.utcnow()
    guessed.commit()
    _login_as(guessed, SPRAY_IP, 'info')
    _login_as(guessed, SPRAY_IP, 'sales')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'sales@{DOMAIN}']]


def test_an_older_catch_that_holds_two_mailboxes_does_not_hide_a_new_login(guessed):
    from app.models import ProtectionHit
    now = datetime.utcnow()
    guessed.add(ProtectionHit(ip=SPRAY_IP, rule='breach', status='alert', reason='x', attempts=2, log_ids=[],
                              usernames=[f'info@{DOMAIN}', f'office@{DOMAIN}'], first_seen=now, last_seen=now))
    guessed.commit()
    _login_as(guessed, SPRAY_IP, 'info')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'info@{DOMAIN}']]


def test_a_mailbox_that_used_the_address_before_the_failures_raises_no_alert(guessed):
    _login_as(guessed, SPRAY_IP, 'info', minutes_ago=24 * 60)
    _evaluate(guessed)
    _login_as(guessed, SPRAY_IP, 'info')
    _login_as(guessed, SPRAY_IP, 'sales')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'sales@{DOMAIN}']]


def test_a_login_during_the_failures_does_not_make_the_address_a_known_one(guessed):
    _login_as(guessed, SPRAY_IP, 'info', minutes_ago=30)
    _login_as(guessed, SPRAY_IP, 'info')
    assert [h.usernames for h in _evaluate(guessed)] == [[f'info@{DOMAIN}']]


def test_an_open_alert_keeps_counting_logins_after_the_window_passed(guessed):
    _login_as(guessed, SPRAY_IP, 'info', minutes_ago=90)
    for _ in range(3):
        _fail(guessed, SPRAY_IP, f'info@{DOMAIN}', minutes_ago=95)
    assert len(_evaluate(guessed)) == 1
    _login_as(guessed, SPRAY_IP, 'info')
    assert _evaluate(guessed) == []
    hit, = _hits(guessed)
    assert hit.attempts == 2 and hit.last_seen > datetime.utcnow() - timedelta(minutes=5)


@pytest.mark.parametrize('written,plain', [('2001:DB8:0:0:0:0:0:7', '2001:db8::7'), ('::ffff:192.0.2.7', '192.0.2.7')])
def test_a_login_address_is_written_the_way_failed_logins_write_it(written, plain):
    from app.services.protection_rules import _dovecot_login, postfix_login
    assert postfix_login('postfix/smtpd', f'ABC123DEF: client=unknown[{written}], sasl_method=PLAIN, '
                                          'sasl_username=a@example.com') == (plain, 'a@example.com')
    assert _dovecot_login(f'imap-login: Login: user=<a@example.com>, method=PLAIN, rip={written}, '
                          'lip=172.22.1.250, TLS') == (plain, 'a@example.com')
