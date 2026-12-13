#!/usr/bin/python3

import argparse
import requests
import sys
import smtplib
import os
from datetime import datetime, timezone
from email.message import EmailMessage
from email.policy import SMTP
from dotenv import load_dotenv

ISSUANCES_URL = 'https://api.certspotter.com/v1/issuances'
ISSUANCE_FIELDS = 'expand=dns_names&expand=issuer&expand=pubkey'

# Args
parser = argparse.ArgumentParser()
parser.add_argument('--domain', nargs='?', type=str, required=True, help='Domain or hostname to monitor in CT logs.')
parser.add_argument('--log', nargs='?', type=str, default="./certmonitor.log", help='Log file for cert hashes to be read from and written to. By default, this is ./certmonitor.log. You must have write permissions to the specified file and enclosing directory. The file and enclosing directory[ies] must already exist.')
parser.add_argument('--destemail', nargs='?', type=str, help='Email to send alerts to if new certs are found in CT log. If no email provided, result will print to stdout only.')
args = parser.parse_args()

# Set up secrets from .env file
load_dotenv()

# Access the Email settings
EMAIL_USER = os.getenv('EMAIL_USER')
EMAIL_PASSWORD = os.getenv('EMAIL_PASSWORD')
EMAIL_SERVER = os.getenv('EMAIL_SERVER')
EMAIL_SERVER_PORT = os.getenv('EMAIL_SERVER_PORT')

def send_email(subject, body):
    message = EmailMessage(policy=SMTP)
    message['From'] = EMAIL_USER
    message['To'] = args.destemail
    message['Subject'] = subject
    message.set_content(body, cte='quoted-printable')
    try:
        server = smtplib.SMTP(EMAIL_SERVER, EMAIL_SERVER_PORT)
        server.starttls()

        try:
            server.ehlo()
        except:
            print('Could not execute EHLO.')

        try:
            server.login(EMAIL_USER, EMAIL_PASSWORD)
        except: 
            print('Could not log in to email server successfully.')

        server.send_message(message)
        server.close()

        print('Email sent!')
    except:
        print('Could not conenct to email server or TLS negotiation error.')

def certificate_time(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00'))

def public_key_status(entry, previous):
    valid_from = certificate_time(entry['not_before'])
    earlier = [(start, key) for start, key in previous if start < valid_from]
    if not earlier:
        return 'No prior match'
    latest = max(start for start, _ in earlier)
    keys = {key for start, key in earlier if start == latest}
    if len(keys) != 1:
        return 'Ambiguous prior match'
    return 'Reused' if entry['pubkey_sha256'] in keys else 'Changed'

def dns_name_set(entry):
    return frozenset(name.lower() for name in entry['dns_names'])

def describe_key(pubkey):
    key_type = pubkey.get('type')
    if key_type == 'rsa':
        bits = pubkey.get('bit_length')
        return f'RSA {bits}' if bits else 'RSA'
    if key_type == 'ecdsa':
        curve = pubkey.get('curve')
        return f'ECDSA {curve}' if curve and curve != 'unknown' else 'ECDSA'
    return key_type.upper() if key_type and key_type != 'unknown' else 'Unknown'

def construct_alert(domain, alert_list):
    count = len(alert_list)
    noun = 'certificate' if count == 1 else 'certificates'
    subject = f'[CT] {domain} | {count} newly seen {noun}'
    sections = [
        f'Certmonitor found {count} newly seen {noun} in Certificate Transparency logs for {domain}.'
    ]
    first_seen = datetime.now(timezone.utc).isoformat(timespec='seconds')
    for entry in alert_list:
        valid_from = certificate_time(entry['not_before'])
        expires = certificate_time(entry['not_after'])
        days = (expires - valid_from).days
        day_unit = 'day' if days == 1 else 'days'
        issuer = (entry.get('issuer') or {}).get('friendly_name') or 'Unknown'
        sections.append(
            f"{', '.join(entry['dns_names'])}\n"
            f"Issuer: {issuer}\n"
            f"Valid from: {entry['not_before']}\n"
            f"Expires: {entry['not_after']}\n"
            f"Duration: {days} {day_unit}\n"
            f"First seen: {first_seen}\n"
            f"Key type: {describe_key(entry.get('pubkey') or {})}\n"
            f"Public key: {entry['public_key_status']}\n"
            f"Certificate SHA-256: {entry['cert_sha256']}\n"
            "Censys (certificate details):\n"
            f"https://platform.censys.io/certificates/{entry['cert_sha256']}\n"
            "crt.sh (public-key search, fallback):\n"
            f"https://crt.sh/?spkisha256={entry['pubkey_sha256']}"
        )

    return subject, '\n\n'.join(sections)

def do_search(self, f, prev_run_set):
    base_url = f'{ISSUANCES_URL}?domain={self}&include_subdomains=true&{ISSUANCE_FIELDS}'
    alert_list = list()
    try:
        request = requests.get(base_url)
        response = request.json()
        previous_by_names = {}
        for entry in response:
            if entry['cert_sha256'] in prev_run_set:
                previous_by_names.setdefault(dns_name_set(entry), []).append(
                    (certificate_time(entry['not_before']), entry['pubkey_sha256'])
                )

        for dct in response:
            if dct['cert_sha256'] not in prev_run_set:
                dct['public_key_status'] = public_key_status(
                    dct, previous_by_names.get(dns_name_set(dct), ())
                )
                alert_list.append(dct)
                f.write(dct['cert_sha256'] + '\n')

    except Exception as e:
        print(e)
    
    return alert_list

def main():
    # Test if we will be sending emails
    send_alert = True
    if any(not var for var in [EMAIL_USER, EMAIL_PASSWORD, EMAIL_SERVER, EMAIL_SERVER_PORT]):
        print(f"Emails will not be sent because email settings are not configured in .env file. To send emails, Please set the EMAIL_ variables in the .env file.")
        send_alert = False

    if not args.destemail:
        print(f"Emails will not be sent because no recipient was specified with '--destemail'.")
        send_alert = False

    # Set up file handler and consume file
    try:
        f = open(args.log, "r+")
    except:
        print(f"Error interacting with log file: {args.log}")

    prev_run_set = set()
    for line in f:
        prev_run_set.add(line.strip())

    alert_list = do_search(args.domain, f, prev_run_set)
    if alert_list:
        subject, body = construct_alert(args.domain, alert_list)
        print(f'\n{body}\n')
        if send_alert:
            send_email(subject, body)

if __name__ == "__main__":
    main()
