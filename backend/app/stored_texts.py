import json
from numbers import Number
from typing import Any, Optional

from . import i18n

CHECK_KEYS = ("spf", "dkim", "dmarc", "dnssec", "tlsa", "mta_sts", "tls_rpt")

TEXTS: dict[str, Any] = {
    "dmarc_history.none": i18n.mark("DMARC history source is enabled but no reports are available yet"),
    "dmarc_history.stale": i18n.mark(
        "DMARC history source: newest report for this domain is {0} days old - data may not reflect current sending activity"),
    "spf.multiple": i18n.mark("Multiple SPF records found ({0}). Only one is allowed"),
    "spf.multiple_invalidates": i18n.mark("Multiple SPF records invalidate ALL records"),
    "spf.not_found": i18n.mark("SPF record not found"),
    "spf.bad_syntax": i18n.mark('Invalid SPF syntax - must start with "v=spf1 " (with space)'),
    "spf.bad_mechanisms": i18n.mark("Invalid SPF mechanisms: {0}"),
    "spf.no_all": i18n.mark('SPF record missing "all" mechanism'),
    "spf.end_with_all": i18n.mark("SPF should end with -all or ~all"),
    "spf.too_many_lookups": i18n.mark("SPF has too many DNS lookups ({0}). Maximum is 10"),
    "spf.lookup_limit": i18n.mark("SPF record exceeds the 10 DNS lookup limit with {0} lookups"),
    "spf.will_fail": i18n.mark("This will cause SPF validation to fail"),
    "spf.pass_all": i18n.mark("SPF uses +all (allows any server). This provides no protection!"),
    "spf.pass_all_anyone": i18n.mark("+all allows anyone to send email as your domain"),
    "spf.not_authorized": i18n.mark_n("Server IP {0} is NOT authorized in SPF record",
                                      "Server IPs {0} are NOT authorized in SPF record"),
    "spf.ip_missing": i18n.mark("Mail server IP not found in SPF record"),
    "spf.strict": i18n.mark("SPF configured correctly with strict -all policy"),
    "spf.strict_authorized": i18n.mark("SPF configured correctly with strict -all policy. Server IP authorized via {0}"),
    "spf.soft": i18n.mark("SPF uses ~all (soft fail). Consider using -all for stricter policy"),
    "spf.soft_authorized": i18n.mark(
        "SPF uses ~all (soft fail). Server IP authorized via {0}. Consider using -all for stricter policy"),
    "spf.neutral": i18n.mark("SPF uses ?all (neutral). Consider using -all for stricter policy"),
    "spf.neutral_minimal": i18n.mark("Using ?all provides minimal protection"),
    "spf.redirect_authorized": i18n.mark("SPF redirects to {0} (Server authorized via {1})"),
    "spf.redirect": i18n.mark("SPF redirects to {0}"),
    "spf.redirect_not_authorized": i18n.mark_n("Server IP {0} not authorized by redirected SPF",
                                               "Server IPs {0} not authorized by redirected SPF"),
    "spf.found": i18n.mark("SPF record found"),
    "spf.ptr": i18n.mark(
        "The ptr mechanism is discouraged (RFC 7208): it is slow and unreliable. This check does not evaluate it"),
    "spf.modifier_typo": i18n.mark("{0} is ignored by SPF. Did you mean {1}:{2}?"),
    "spf.no_domain": i18n.mark("Domain does not exist"),
    "spf.no_txt": i18n.mark("No TXT records found"),
    "spf.failed": i18n.mark("Failed to check SPF. Check the application logs."),
    "dkim.revoked": i18n.mark("DKIM key is revoked (p= is empty)"),
    "dkim.testing": i18n.mark("DKIM is in TESTING mode (t=y)"),
    "dkim.testing_detail": i18n.mark(
        "Emails will pass validation even with invalid signatures. Remove t=y for production!"),
    "dkim.strict_subdomain": i18n.mark("DKIM uses strict subdomain mode (t=s)"),
    "dkim.sha1": i18n.mark("DKIM uses SHA1 hash algorithm (h=sha1)"),
    "dkim.unknown_key_type": i18n.mark("Unknown key type: {0}"),
    "dkim.key_mismatch": i18n.mark("Public key (p=) does not match the key in mailcow"),
    "dkim.bad_version": i18n.mark("Unsupported version (v={0})"),
    "dkim.key_type_mismatch": i18n.mark("Key type k={0} does not match mailcow (k={1})"),
    "dkim.hash_not_allowed": i18n.mark("h={0} does not allow {1}, which mailcow signs with"),
    "dkim.tag_missing": i18n.mark("{0}={1} from the mailcow record is missing"),
    "dkim.tag_extra": i18n.mark("{0}={1} is not in the mailcow record"),
    "dkim.tag_differs": i18n.mark("{0}={1} differs from mailcow ({0}={2})"),
    "dkim.not_configured": i18n.mark("DKIM not configured in mailcow"),
    "dkim.bad_config": i18n.mark("Invalid DKIM configuration format"),
    "dkim.empty_config": i18n.mark("DKIM record is empty in mailcow configuration"),
    "dkim.error": i18n.mark("Error: {0}"),
    "dkim.issue_detail": i18n.mark("{0} - {1}"),
    "dkim.mismatch": i18n.mark("DKIM record mismatch"),
    "dkim.has_warnings": i18n.mark("DKIM configured but has warnings"),
    "dkim.ok": i18n.mark("DKIM configured correctly"),
    "dkim.not_found": i18n.mark("DKIM record not found at {0}"),
    "dkim.no_txt": i18n.mark("No TXT record at {0}"),
    "dkim.timeout": i18n.mark("DNS query timeout"),
    "dkim.failed": i18n.mark("Failed to check DKIM. Check the application logs."),
    "dmarc.not_found": i18n.mark("DMARC record not found"),
    "dmarc.add_record": i18n.mark('Add a DMARC record with at least "quarantine" policy'),
    "dmarc.configured": i18n.mark("DMARC configured with {0} policy"),
    "dmarc.weak": i18n.mark("DMARC policy is too weak ({0})"),
    "dmarc.consider_stronger": i18n.mark('Consider using "quarantine" or "reject" policy for better email protection'),
    "dmarc.no_record": i18n.mark("No DMARC record configured"),
    "dmarc.failed": i18n.mark("Failed to check DMARC. Check the application logs."),
    "dnssec.failed": i18n.mark("Could not check DNSSEC. Check the application logs."),
    "dnssec.validation_fails": i18n.mark(
        "DNSSEC validation fails - resolvers that check signatures cannot resolve this domain"),
    "dnssec.validation_fails_hint": i18n.mark(
        "Mail to and from this domain can fail. Check that the DS record at your "
        "registrar matches the keys your DNS provider publishes."),
    "dnssec.lookup_failed": i18n.mark("DNS lookup failed for this domain"),
    "dnssec.no_domain": i18n.mark("Domain not found in DNS - cannot check DNSSEC"),
    "dnssec.validated": i18n.mark("DNSSEC signed and validated"),
    "dnssec.no_ds": i18n.mark(
        "DNSSEC keys are published but not validated - the DS record is missing at the registrar"),
    "dnssec.publish_ds": i18n.mark("Publish the DS record at your registrar to complete the DNSSEC setup."),
    "dnssec.not_enabled": i18n.mark("DNSSEC not enabled for this domain"),
    "dnssec.enable_hint": i18n.mark(
        "DNSSEC protects your DNS records from spoofing and is required for DANE. "
        "Enable it at your DNS provider, then publish the DS record at your registrar."),
    "tlsa.not_checked": i18n.mark("Not checked: {0}. Only the first {1} mail servers are checked."),
    "tlsa.null_mx": i18n.mark("Domain does not accept mail (null MX) - DANE/TLSA does not apply"),
    "tlsa.mx_lookup_failed": i18n.mark("Could not look up MX records - cannot check DANE/TLSA"),
    "tlsa.no_mx": i18n.mark("No MX records found - cannot check DANE/TLSA"),
    "tlsa.lookup_failed": i18n.mark("Could not look up TLSA records for {0}"),
    "tlsa.none_on_checked": i18n.mark("No TLSA records on the {0} mail servers checked"),
    "tlsa.none_published": i18n.mark("No DANE/TLSA records published for {0}"),
    "tlsa.optional": i18n.mark(
        "DANE is optional. If you publish TLSA records, senders can verify your "
        "TLS certificate through DNSSEC. Requires a DNSSEC-signed zone."),
    "tlsa.missing": i18n.mark(
        "No TLSA record for: {0}. Every MX host should publish one, or senders may fail to deliver."),
    "tlsa.lookup_failed_some": i18n.mark("Could not look up TLSA records for: {0}"),
    "tlsa.not_311": i18n.mark(
        'None of the records use the recommended "3 1 1" combination '
        "(DANE-EE, SPKI, SHA-256), which is what mailcow publishes by default."),
    "tlsa.unvalidated_mx": i18n.mark("MX records of {0}"),
    "tlsa.unvalidated_tlsa": i18n.mark("TLSA record of {0}"),
    "tlsa.unvalidated_address": i18n.mark("address of {0}"),
    "tlsa.not_validated": i18n.mark("Not DNSSEC validated: {0}"),
    "tlsa.cert_match": i18n.mark("{0}: certificate matches the TLSA record"),
    "tlsa.cert_mismatch": i18n.mark("{0}: certificate does not match the TLSA record"),
    "tlsa.cert_unreachable": i18n.mark(
        "{0}: certificate not compared - could not connect on port 25 from this server"),
    "tlsa.cert_not_verifiable": i18n.mark(
        "{0}: certificate not compared - only DANE-EE (usage 3) records can be checked"),
    "tlsa.cert_busy": i18n.mark(
        "{0}: certificate not compared - too many checks were running at once, run the check again"),
    "tlsa.mismatch_active": i18n.mark(
        "TLSA record does not match the certificate of {0} - senders that use DANE will refuse to deliver"),
    "tlsa.mismatch_inactive": i18n.mark(
        "TLSA record does not match the certificate of {0} - mail will fail once DNSSEC is enabled"),
    "tlsa.unvalidated": i18n.mark(
        "TLSA records are published but not DNSSEC validated - senders ignore them, so DANE is not active"),
    "tlsa.active": i18n.mark_n(
        "DANE active - TLSA records validated and matching the certificate on {0} mail server(s)",
        "DANE active - TLSA records validated and matching the certificate on {0} mail server(s)"),
    "tlsa.active_partial": i18n.mark(
        "DANE active - TLSA records validated, certificate not compared on every mail server"),
    "tlsa.failed": i18n.mark("Failed to check TLSA. Check the application logs."),
    "mta_sts.lookup_failed": i18n.mark("Could not check MTA-STS record. Check the application logs."),
    "mta_sts.not_published": i18n.mark("MTA-STS record not published"),
    "mta_sts.publish_hint": i18n.mark(
        "Publish a TXT record at _mta-sts.{0} and a policy file to let senders require TLS for this domain"),
    "mta_sts.multiple": i18n.mark(
        "{0} MTA-STS records published - senders ignore the record unless there is exactly one"),
    "mta_sts.policy_unreachable": i18n.mark("MTA-STS record exists but the policy file could not be fetched."),
    "mta_sts.policy_unreachable_hint": i18n.mark(
        "Senders that support MTA-STS treat a published record "
        "with an unreachable policy as a hard failure"),
    "mta_sts.no_version": i18n.mark('MTA-STS policy file is missing "version: STSv1"'),
    "mta_sts.bad_mode": i18n.mark("MTA-STS policy has an invalid mode: {0}"),
    "mta_sts.mode": i18n.mark("Mode: {0}"),
    "mta_sts.policy_id": i18n.mark("Policy id: {0}"),
    "mta_sts.max_age": i18n.mark("Max age: {0} seconds"),
    "mta_sts.policy_mx": i18n.mark("Policy MX: {0}"),
    "mta_sts.mx_not_covered_enforced": i18n.mark(
        "MX not covered by the enforced MTA-STS policy: {0} - senders will refuse to deliver through it"),
    "mta_sts.mx_not_covered": i18n.mark("MX not covered by the policy: {0}"),
    "mta_sts.enforced": i18n.mark("MTA-STS enforced"),
    "mta_sts.testing": i18n.mark(
        "MTA-STS policy is in testing mode - failures are reported but delivery is not protected"),
    "mta_sts.mode_none": i18n.mark('MTA-STS policy mode is "none" - the policy is effectively disabled'),
    "mta_sts.failed": i18n.mark("MTA-STS check failed. Check the application logs."),
    "tls_rpt.not_published": i18n.mark("TLS-RPT record not published"),
    "tls_rpt.publish_hint": i18n.mark(
        "Publish a TXT record at _smtp._tls.{0} with a rua address to receive TLS reports from sending servers"),
    "tls_rpt.multiple": i18n.mark(
        "{0} TLS-RPT records published - senders ignore them unless there is exactly one"),
    "tls_rpt.unsupported_uri": i18n.mark("Senders only deliver to mailto: and https: addresses, not {0}"),
    "tls_rpt.no_rua": i18n.mark("TLS-RPT record has no valid rua address - no reports will be sent"),
    "tls_rpt.configured": i18n.mark("TLS-RPT configured"),
    "tls_rpt.failed": i18n.mark("Could not check TLS-RPT record. Check the application logs."),
    "maxmind.invalid": i18n.mark("Invalid"),
    "maxmind.status": i18n.mark("Status {0}"),
    "maxmind.connection_error": i18n.mark("Connection error"),
    "blocklist.zone_typo": i18n.mark("Query rejected (typing error in the zone name) - status unknown"),
    "blocklist.open_resolver": i18n.mark(
        "Query rejected: sent via a public/open DNS resolver. Set BLACKLIST_DNS_SERVERS to your own recursive "
        "resolver (mailcow: 172.22.1.254) - status unknown"),
    "blocklist.too_many_queries": i18n.mark("Query rejected: too many queries from this resolver - status unknown"),
    "blocklist.rejected": i18n.mark("Query rejected ({0}) - status unknown"),
    "blocklist.local_answer": i18n.mark(
        "Invalid answer (127.0.0.1): the DNS resolver appears to block or rewrite this RBL domain - status unknown"),
    "blocklist.spamhaus_unexpected": i18n.mark(
        "Unexpected Spamhaus answer ({0}) - not a documented listing code - status unknown"),
    "blocklist.rewritten": i18n.mark(
        "Invalid DNSBL answer ({0}) - the DNS resolver appears to rewrite NXDOMAIN responses - status unknown"),
    "blocklist.resolvers_failed": i18n.mark("All DNS resolvers failed - {0}"),
    "blocklist.starting": i18n.mark("Initializing batch scan..."),
    "blocklist.cooldown": i18n.mark("Cooldown 10s before checking {0}..."),
    "channels.too_slow": i18n.mark("The destination took too long to respond. Try sending a test again."),
    "channels.unreadable_url": i18n.mark(
        "Could not send the notification. Check the destination URL and credentials."),
    "channels.unexpected": i18n.mark("The send failed with an unexpected error. Check the application logs."),
    "channels.enter": i18n.mark("Enter {0}."),
    "channels.bad_url": i18n.mark("{0} is not a valid URL. Enter the full address, starting with https://"),
    "channels.not_whole_number": i18n.mark("{0} must be a whole number, such as 42"),
    "channels.unknown_service": i18n.mark("Unknown destination service: {0}. Select a service from the list."),
    "channels.redirected": i18n.mark(
        "HTTP {0}: the server redirected the request, and redirects are not followed. "
        "Enter the final URL of the service."),
    "channels.http_error": i18n.mark("HTTP {0}: {1}"),
    "jobs.github_status": i18n.mark("GitHub API returned {0}"),
    "jobs.import_failed": i18n.mark("Could not import {0}"),
    "credentials.see_settings": i18n.mark("{0}. See Settings > mailcow."),
    "credentials.unchecked_first": i18n.mark("The {0} could not be checked"),
    "credentials.unchecked": i18n.mark("the {0} could not be checked"),
    "credentials.unreachable_first": i18n.mark("The {0} could not be reached"),
    "credentials.unreachable": i18n.mark("the {0} could not be reached"),
    "credentials.rejected_first": i18n.mark("The {0} was rejected"),
    "credentials.rejected": i18n.mark("the {0} was rejected"),
    "credentials.read_only_first": i18n.mark("The {0} has no write access"),
    "credentials.read_only": i18n.mark("the {0} has no write access"),
    "credentials.not_accepted_first": i18n.mark("The {0} was not accepted"),
    "credentials.not_accepted": i18n.mark("the {0} was not accepted"),
    "geoip.download_failed_location": i18n.mark(
        "Could not download the location database from MaxMind. Check your account ID and license key in "
        "Settings > GeoIP, then try again. If it still fails, check the application logs for details."),
    "geoip.download_failed_network": i18n.mark(
        "Could not download the network information database from MaxMind. Check your account ID and license key "
        "in Settings > GeoIP, then try again. If it still fails, check the application logs for details."),
    "geoip.download_failed_both": i18n.mark(
        "Could not download the location and network information databases from MaxMind. Check your account ID "
        "and license key in Settings > GeoIP, then try again. If it still fails, check the application logs for "
        "details."),
    "geoip.ip2location_failed_location": i18n.mark(
        "Could not download the location database from IP2Location. Try again later. If it still fails, check the "
        "application logs for details."),
    "geoip.ip2location_failed_network": i18n.mark(
        "Could not download the network information database from IP2Location. Try again later. If it still fails, "
        "check the application logs for details."),
    "geoip.ip2location_failed_both": i18n.mark(
        "Could not download the location and network information databases from IP2Location. Try again later. If "
        "it still fails, check the application logs for details."),
    "jobs.geoip_not_configured": i18n.mark("Add a MaxMind account ID and license key in Settings > GeoIP."),
    "jobs.no_monitored_hosts": i18n.mark("No monitored hosts available"),
    "jobs.alias_domains_unread": i18n.mark("Alias domains could not be read: {0}"),
    "jobs.no_domains": i18n.mark("No domains"),
    "jobs.api_not_configured": i18n.mark("API not configured"),
    "jobs.smtp_not_turned_off": i18n.mark("Could not turn SMTP off for {0}"),
    "jobs.summary_not_set_up": i18n.mark(
        "Set an admin email in Settings > Notifications and a mail server in Settings > SMTP."),
    "jobs.domains_wait": i18n.mark(
        "Waiting for the list of this server's domains, so mail to them is never blocked or deleted"),
    "jobs.spam_blocks_no_password": i18n.mark(
        "Waiting to load this app's Rspamd blocks into the list: the Rspamd password is not set."),
    "jobs.spam_blocks_wait": i18n.mark("Waiting to load this app's Rspamd blocks into the list: {0}"),
    "jobs.queue_delete_failed": i18n.mark("Queue delete failed: {0}"),
    "jobs.queue_delete_not_confirmed": i18n.mark("mailcow did not confirm the deletion: {0}"),
    "jobs.temporary_bans_kept": i18n.mark("Security's temporary bans could not be taken out of Fail2ban: {0}"),
    "jobs.feature_data_kept": i18n.mark("The data of {0} could not be deleted: {1}"),
    "mailcow.rw_key_rejected": i18n.mark(
        "mailcow rejected the Read-Write API key. Check in mailcow under "
        "System → Configuration → Access → Administrators → API "
        "that the key is correct and active, and that the IP address of this server is allowed. "
        "A key from mailcow.conf has its allowed IPs there (API_ALLOW_FROM). "
        "Settings → mailcow can check the key."),
    "mailcow.rw_key_read_only": i18n.mark(
        "The Read-Write API key is a read-only key in mailcow. "
        "Put a key with Read-Write Access from System → Configuration → Access → Administrators → API "
        "in Settings → mailcow."),
    "mailcow.write_unknown": i18n.mark(
        "mailcow did not confirm the change. It may still be running. Check the result before trying again."),
    "mailcow.unreachable": i18n.mark("mailcow cannot be reached. It is tried again within 30 seconds."),
    "mailcow.smtp_off_refused": i18n.mark("mailcow did not disable SMTP for {0}: {1}"),
    "mailcow.smtp_on_refused": i18n.mark("mailcow did not re-enable SMTP for {0}: {1}"),
    "reports.too_large": i18n.mark("The report is larger than 10 MB, or expands to more than 10 MB."),
    "reports.not_finite": i18n.mark("The report has a number that is not finite."),
    "reports.unsupported_value": i18n.mark("The report has a value of an unsupported type."),
    "reports.zip_with_several": i18n.mark(
        "The ZIP file holds more than one report. Send each report in its own file."),
    "reports.too_many_records_all": i18n.mark("The reports have more than {0} records."),
    "reports.too_much_data": i18n.mark("The reports hold more than {0} MB of data."),
    "reports.too_many_records": i18n.mark("The report has more than {0} records."),
    "reports.too_many_policies": i18n.mark("The report has more than {0} policies and failure details."),
    "tls.untrusted_in_section": i18n.mark(
        "The server's TLS certificate is not trusted ({0}). If this server uses a self-signed certificate, set {1} "
        "to Off (Settings > {2}, or the environment); otherwise check the host name and the certificate."),
    "tls.untrusted": i18n.mark(
        "The server's TLS certificate is not trusted ({0}). If this server uses a self-signed certificate, set {1} "
        "to Off; otherwise check the host name and the certificate."),
    "imap.folders_not_listed": i18n.mark("The server did not list its folders"),
    "imap.incomplete": i18n.mark("IMAP server configuration incomplete: host={0}, port={1}"),
    "imap.refused": i18n.mark(
        "Cannot connect to IMAP server {0}:{1} - Connection refused. Please check if the server is running and "
        "accessible."),
    "imap.connect_failed": i18n.mark("Failed to connect to IMAP server {0}:{1}: {2}"),
    "imap.search_refused": i18n.mark("The IMAP server refused the search for report emails"),
    "imap.unread_search_refused": i18n.mark("The IMAP server refused the search for unread emails"),
    "imap.flag_refused": i18n.mark("The IMAP server refused to set {0} on email {1}"),
    "imap.remove_refused": i18n.mark("The IMAP server refused to remove email {0}"),
    "imap.emails_kept_unread": i18n.mark("The server kept showing emails in {0} that were already handled as unread"),
    "dmarc.details_not_stored": i18n.mark("The details of this email could not be stored"),
    "dmarc.unknown_error": i18n.mark("Unknown error"),
    "dmarc.interrupted": i18n.mark("Interrupted: the app stopped during the import"),
    "dmarc.email_too_large": i18n.mark(
        "The email is {0} MB, larger than the {1} MB a report email may have, so it was not downloaded"),
    "dmarc.fetch_failed": i18n.mark("Failed to fetch email {0}"),
    "dmarc.too_many_files": i18n.mark(
        "The email has {0} report files, more than the {1} allowed, so nothing from it was imported."),
    "dmarc.limit_stops_email": i18n.mark("{0}: {1} Nothing from this email was imported."),
    "dmarc.not_parsed": i18n.mark("Failed to parse: {0}"),
    "dmarc.not_stored": i18n.mark("Error processing {0}: {1}"),
    "dmarc.not_saved": i18n.mark("The reports could not be saved: {0}"),
    "dmarc.folders_missing": i18n.mark("Folder not found or not readable: {0}"),
    "dmarc.folders_unreadable": i18n.mark("{0} folders could not be read from the server's folder list"),
    "dmarc.folder_not_selected": i18n.mark("Failed to select folder {0}"),
    "dmarc.emails_failed": i18n.mark("{0} emails failed to process"),
    "protection.trap": i18n.mark_n("Tried the trap account {0}", "Tried the trap accounts {0}"),
    "protection.unknown_accounts": i18n.mark("Tried {0} accounts that do not exist within {1} minutes"),
    "protection.repeat_offender": i18n.mark("Banned by Fail2ban {0} times in {1} days"),
    "protection.subnet": i18n.mark("{0} addresses in {1} attacked within {2} hours"),
    "protection.country": i18n.mark("Failed to log in from {0}"),
    "protection.breach_after_failures": i18n.mark("{0} logged in after {1} failed tries from the same address"),
    "protection.breach_new_country": i18n.mark("{0} logged in from {1}, a country it did not use in 30 days"),
    "protection.turned_off": i18n.mark("Security was turned off before the ban was written"),
    "protection.settings_unread": i18n.mark("Could not read the Fail2ban settings from mailcow"),
    "protection.change_not_confirmed": i18n.mark("mailcow did not confirm the Fail2ban change"),
    "protection.allowlisted": i18n.mark("On the allowlist now, so it was not banned"),
    "protection.not_written": i18n.mark("The change could not be written to mailcow"),
    "protection.refused": i18n.mark("mailcow refuses to ban {0}"),
    "protection.not_banned_yet": i18n.mark("Not banned yet: {0}"),
    "alerts.volume_spike_title": i18n.mark("Outbound volume spike: {0}"),
    "alerts.volume_spike": i18n.mark(
        "Mailbox {0} sent {1} messages in the last {2} minutes ({3}/hour), about {4}x its "
        "baseline of {5}/hour over the past {6} days."),
    "alerts.volume_spike_advice": i18n.mark(
        "This can indicate a compromised mailbox sending spam. Review the "
        "mailbox's recent activity and consider resetting its password."),
    "alerts.auth_burst_title": i18n.mark("Authentication failure burst: {0}"),
    "alerts.auth_burst": i18n.mark_n(
        "{0} authentication failures for '{1}' from {2} source IP(s) in the last {3} minutes.",
        "{0} authentication failures for '{1}' from {2} source IP(s) in the last {3} minutes."),
    "alerts.auth_burst_advice": i18n.mark(
        "This can indicate a brute-force or credential-stuffing attack. "
        "Verify the account is secured and consider blocking the source IPs."),
    "alerts.smtp_block_title": i18n.mark("SMTP disabled (abuse protection): {0}"),
    "alerts.smtp_block": i18n.mark(
        "SMTP sending was disabled for {0} after {1} outbound messages in {2} minutes (limit: {3})."),
    "alerts.smtp_block_revoked": i18n.mark(
        "Its app passwords were revoked, so mail apps that signed in with one stop working. "
        "App passwords revoked: {0}."),
    "alerts.smtp_block_unchanged": i18n.mark("IMAP access is unchanged. App passwords revoked: {0}."),
    "alerts.smtp_block_advice": i18n.mark(
        "Review the mailbox, reset its password, then re-enable SMTP from Security → Settings → Outgoing spam."),
    "alerts.dns_change_title": i18n.mark("DNS changes detected for {0}"),
    "alerts.dns_one": i18n.mark("{0} changed."),
    "alerts.dns_two": i18n.mark("{0} and {1} changed."),
    "alerts.dns_more": i18n.mark("{0}, {1} and {2} more changed."),
    "dane.mismatch": i18n.mark("TLSA record does not match the certificate of {0}"),
    "alerts.dmarc_import_title": i18n.mark("DMARC & TLS report import errors"),
    "alerts.dmarc_import": i18n.mark_n("Could not fully import {0} report email.",
                                       "Could not fully import {0} report emails."),
    "alerts.breach_title": i18n.mark("Possible stolen password: {0}"),
    "alerts.breach": i18n.mark("An unusual sign-in may mean someone else has access."),
    "alerts.ban_failed_title": i18n.mark("Protection rules could not ban addresses"),
    "alerts.ban_failed": i18n.mark_n("Could not ban {0} address or network.",
                                     "Could not ban {0} addresses or networks."),
}


def text(code: str, *values, count: Optional[int] = None) -> dict:
    if code not in TEXTS:
        raise KeyError(f"Unknown stored text code: {code}")
    entry: dict[str, Any] = {"code": code}
    if values:
        entry["values"] = list(values)
    if count is not None:
        entry["count"] = count
    return entry


def joined(*parts) -> dict:
    return {"parts": list(parts)}


def marked(key: str) -> dict:
    return {"mark": key}


def outside(value: str) -> dict:
    return {"parts": [value]}


def _dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _longest(holder, best=None):
    keys = range(len(holder)) if isinstance(holder, list) else ("values", "parts")
    for key in keys:
        if isinstance(holder, dict) and not isinstance(holder.get(key), list):
            continue
        item = holder[key]
        if isinstance(item, str):
            if best is None or len(item) > len(best[0][best[1]]):
                best = (holder, key)
        elif isinstance(item, (list, dict)):
            best = _longest(item, best)
    return best


def encode(value, size: Optional[int] = None) -> str:
    if isinstance(value, str):
        return value
    raw = _dumps(value)
    if size is None or len(raw) <= size:
        return raw
    shortened = json.loads(raw)
    while len(raw) > size:
        found = _longest(shortened)
        if found is None or not found[0][found[1]]:
            break
        holder, key = found
        holder[key] = holder[key][:len(holder[key]) - max(1, (len(raw) - size) // 6)]
        raw = _dumps(shortened)
    return raw


def stored(value):
    if not isinstance(value, str) or not value.startswith('{"'):
        return value
    try:
        parsed = json.loads(value)
    except (ValueError, RecursionError):
        return value
    if isinstance(parsed, dict) and ("code" in parsed or "parts" in parsed):
        return parsed
    return value


def render_stored(value):
    return render(stored(value))


def english(value):
    with i18n.speaking(i18n.DEFAULT_LANGUAGE):
        return render(value)


class TextError(Exception):
    def __init__(self, text: dict):
        self.text = text
        super().__init__(english(text))


def error_text(error: BaseException) -> dict:
    if isinstance(error, TextError):
        return error.text
    return outside(str(error))


def _value(value):
    if isinstance(value, list):
        return ", ".join(str(render(item)) for item in value)
    return render(value)


def render(value):
    if not isinstance(value, dict):
        return value
    if "mark" in value:
        return i18n.t(value["mark"]) if isinstance(value["mark"], str) else ""
    if "parts" in value:
        parts = value["parts"]
        result = "".join(str(render(part)) for part in parts) if isinstance(parts, list) else ""
    else:
        result = _render_code(value)
    limit = value.get("limit")
    if isinstance(limit, int) and not isinstance(limit, bool) and limit >= 0:
        result = result[:limit]
    return result


def _render_code(value):
    code = value.get("code")
    template = TEXTS.get(code) if isinstance(code, str) else None
    values = value.get("values", [])
    if template is None or not isinstance(values, list):
        return code if isinstance(code, str) else ""
    filled = [_value(item) for item in values]
    if isinstance(template, tuple):
        count = value.get("count")
        if not isinstance(count, Number) or isinstance(count, bool):
            count = 0
        return i18n.tn_marked(count, template, *filled)
    return i18n.t(template, *filled)


def render_check(check):
    if not isinstance(check, dict):
        return check
    shown = dict(check)
    if "message" in shown:
        shown["message"] = render(shown["message"])
    for key in ("warnings", "info"):
        if isinstance(shown.get(key), list):
            shown[key] = [render(item) for item in shown[key]]
    return shown


def render_checks(checks):
    if not isinstance(checks, dict):
        return checks
    return {key: render_check(value) if key in CHECK_KEYS else value for key, value in checks.items()}
