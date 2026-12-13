# certmonitor
Certmonitor is a script to monitor certificates issued for your domain. 

Certmonitor is developed with the lowest common demoninator in mind. Basic output will be printed to stdout. Optionally, basic, plain text email alerting can be set up. Automation and regular monitoring can be set up with a cronjob (details below). 

# Dependencies

Certmonitor relies on external services:

1. sslmate free tier certifiate transparency API.
1. Email account with exteranl SMTP access with tunneled plain text username and password login.

## sslmate

No API key is required for up to 10 domain queries per hour from an IP address. Details [here](https://sslmate.com/ct_search_api/)

## Email account to send alerts from

I recommend setting up a Gmail account to use for IT infrastructure alerts. Although, given that this script levereges `smtplib` to send plain text email, any email provider can be used that supports SMTP over SSL with tunneled plain text credentials. 

If you choose to set up a Gmail account to use for alerts, you must open the account, enable MFA, enable SMTP/IMAP, and create an app password. Copy the app passowrd and it will be popualted in to the `.env` file for certmonitor. 

# Installation and Setup

It is recommended to use a Python Virtual Environment (venv) for running certmonitor. Create and activate the venv as outlined below. 

```
python3 -m venv <virtual_environment_name>
source <path_to_venv>/bin/activate
```
Once the Python venv is installed and activated, install Python library dependencies. Pythong library dependencies are provided in a `requirements.txt` file. 
```
python3 -m pip install -r requirements.txt
```

## Setting up the `.env` File

Certmonitor will search for the `.env` file in the same directory as `certmonitor.py`. Below is a template for you to create your own `.env` file:

```
EMAIL_USER = '@gmail.com'
EMAIL_PASSWORD = 'xxxx xxxx xxxx xxxx'
EMAIL_SERVER = 'smtp.gmail.com'
EMAIL_SERVER_PORT = 587
```

## Setting up Log File

Certmonitor will, by default, use `./certmonitor.log` as the log file for previously seen certificates. SHA-256 hashes are logged in this file. Each subsequent run will consume this file and compare the currently active certificates found querying sslmate's API to the certificates alerady seen in the log file. If active certificates are seen for the first time, an email alert will be sent if alerting is configured. 

# Usage

```
usage: certmonitor.py [-h] --domain [DOMAIN] [--log [LOG]] [--destemail [DESTEMAIL]]

options:
  -h, --help            show this help message and exit
  --domain [DOMAIN]     Domain or hostname to monitor in CT logs.
  --log [LOG]           Log file for cert hashes to be read from and written to. By default, this is ./certmonitor.log.
                        You must have write permissions to the specified file and enclosing directory. The file and
                        enclosing directory[ies] must already exist.
  --destemail [DESTEMAIL]
                        Email to send alerts to if new certs are found in CT log. If no email provided, result will
                        print to stdout only.
```

## Usage with `cron`

Cron jobs are an easy way to automate regular queries and alerting. Below is an example of a cron job that will run once per hour, at 20 minutes past the hour, utilizing the Python virtual enviornment. 

`20 * * * * /home/user/certmonitor/venv/bin/python /home/user/certmonitor/certmonitor.py --domain <domain> --log /home/user/certmonitor/certmonitor.log --destemail <email_recipient> >/dev/null 2>&1`

You may also use this foundation to create a bash script and call the bash script from the cron job. 

# Results

When Certmonitor discovers an unseen certificate, it prints the alert body to stdout and sends it as plain text if email is configured. The email subject includes the monitored domain and the number of newly seen certificates.

```
Subject: [CT] example.com | 1 newly seen certificate

Certmonitor found 1 newly seen certificate in Certificate Transparency logs for example.com.

example.com, *.example.com
Issuer: Let's Encrypt
Valid from: 2026-12-12T21:58:00Z
Expires: 2027-03-12T21:58:00Z
Duration: 90 days
First seen: 2026-12-12T22:20:00+00:00
Key type: ECDSA P-384
Public key: Changed
Certificate SHA-256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
crt.sh (certificates using this key):
https://crt.sh/?spkisha256=PUBLIC_KEY_SHA256
Cert Spotter (exact issuance, fallback):
https://api.certspotter.com/v1/issuances/ISSUANCE_ID?expand=dns_names&expand=issuer&expand=pubkey
```

Duration counts complete 24-hour periods from Valid from to Expires. First seen records when Certmonitor discovered the certificate.

Public key compares the alert with the latest earlier certificate in the current Cert Spotter response that has the same DNS names and is already in the seen log. When the response has no eligible prior certificate or the latest candidates disagree, the alert reports that instead.

The crt.sh search can include certificates and precertificates that share the public key. The Cert Spotter link opens the exact issuance record if crt.sh has no match.
