# The check passed, but a client sees a certificate warning

**Both can be right.** The green run and your client’s browser may have reached different servers, or the same one at different times. Test the site’s addresses one by one, then ask the right team one precise question.

In [one public case](https://community.letsencrypt.org/t/net-err-cert-date-invalid-but-certificate-is-valid/143724?page=4), the site’s operator reported that DNS sometimes returned the previous server’s IPv6 address after a move. That’s the operator’s account, not a vendor’s finding.

[Boring Utils](https://boringutils.com) makes this Action. This page covers v1.3.0.

## 1. Ask what the client saw

Ask them not to click past the warning, and to send you:

- the exact hostname in the address bar
- the error code, the time and their time zone
- the certificate’s expiry time and SHA-256 fingerprint, if the browser shows them

The Action’s summary shows expiry in UTC, to the second. A browser may show local time, or only a date. So different dates can be one certificate, and the same day can be two. Matching fingerprints settle it: the Action shows none, but step 3 does.

Check their device’s date and time too.

## 2. Check what the green run covered

Open the [exact run](https://docs.github.com/en/actions/how-tos/monitor-workflows/view-workflow-run-history) and find “Certificate and domain expiry” in its summary.

- **Job:** make sure it ran. A [skipped job reports “Success”](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions), and [`continue-on-error`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idstepscontinue-on-error) can let a job pass with “Failure” in the table.
- **Domain:** find the exact hostname. `example.com` doesn’t cover `www.example.com`, even if it redirects there.
- **Certificate:** “OK” and “Warning” were verified. With `fail-on-warning: false`, a warning alone doesn’t fail the run. “Skipped” wasn’t checked, because [`registration-only`](https://github.com/hal-boring-utils/check-expiry-action/blob/v1.3.0/check_expiry.py#L583-L584) lists the name.
- **Registration:** “Unknown” here says nothing about the certificate.

For each name it checks over TLS, the Action takes the [first address that accepts a TCP connection](https://docs.python.org/3/library/socket.html#socket.create_connection), then [tries TLS there](https://github.com/hal-boring-utils/check-expiry-action/blob/v1.3.0/check_expiry.py#L365-L391). That’s at most one verified connection per name, to an address the table doesn’t show.

## 3. Test one address at a time

Start with the A and AAAA records in the site’s DNS zone or, behind a CDN, the CDN’s addresses. Those are the intended addresses. Compare them with the ones DNS returns for the hostname on your client’s network. If you don’t recognize one, don’t test it yet: ask whoever runs the site’s DNS about it first. Test only public addresses that you or your client run, or have permission to test.

On the first line, replace the hostname and the IP address, and keep the quotes. Write international names in ASCII (punycode, `xn--`). Run it once per address, on one macOS or Linux computer with Python 3.11 or later.

Don’t put an IP address in the Action’s `domains` input instead. That would check the certificate for the IP address, not for the hostname.

```sh
python3 -I - 'www.example.com' '192.0.2.10' <<'PY'
import hashlib, ipaddress, re, socket, ssl, sys, time
from datetime import datetime, timezone

LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"

def utc(seconds):
    moment = datetime.fromtimestamp(seconds, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

def stop(code, *lines):
    print(*lines, sep="\n")
    sys.exit(code)

try:
    host, ip = sys.argv[1:]
    labels = host.split(".")
    if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(LABEL, label) for label in labels)
            or "%" in ip):
        raise ValueError
    ip = str(ipaddress.ip_address(ip))
except ValueError:
    stop(2, "Result: NOT RUN",
         "Give one ASCII hostname, then one IP address.",
         "No URL, port or brackets.")

print("Checked:", utc(time.time()))
print("Hostname (SNI):", host)
print("Address:", ip, "port 443")

context = ssl.create_default_context()
try:
    with socket.create_connection((ip, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
except ssl.SSLCertVerificationError as error:
    stop(1, "Result: NOT VERIFIED",
         f"Reason: {error.verify_message!a}",
         f"OpenSSL code: {error.verify_code}")
except (OSError, ValueError) as error:
    stop(3, "Result: UNKNOWN, no TLS connection completed",
         f"Reason: {error!a}")

print("Result: VERIFIED at this address")
print("Valid until:", utc(ssl.cert_time_to_seconds(cert["notAfter"])))
print("Certificate SHA-256:", hashlib.sha256(der).hexdigest())
PY
```

It checks the certificate for that hostname with [Python’s default verification](https://docs.python.org/3/library/ssl.html#ssl.create_default_context), requests no page and sends us nothing. Connecting and TLS each have a 10-second timeout, which isn’t a deadline for the whole run.

- **VERIFIED:** this computer trusts the certificate for that hostname. Different valid certificates on different addresses aren’t a fault by themselves. To compare fingerprints, ignore colons and capitals.
- **NOT VERIFIED:** read the reason. “certificate has expired” can mean the site’s certificate or [one above it in the chain](https://docs.openssl.org/3.0/man3/X509_STORE_CTX_get_error/). Python gives no date or fingerprint here.
- **UNKNOWN:** no TLS connection completed, so it says nothing about the certificate.
- **NOT RUN:** the script didn’t accept the hostname or IP address as typed, and connected to nothing. Correct the first line and run it again.

## 4. If one address passes and another fails, ask

*A made-up example:* a client reports `NET::ERR_CERT_DATE_INVALID` on `www.example.com`, but that morning’s run says “OK”. From one computer, the agency gets:

- `192.0.2.10`: VERIFIED
- `2001:db8::10`: NOT VERIFIED, “certificate has expired”

Results can change with route and time, and a split doesn’t show its cause. So the agency changes nothing yet and asks. For a split like this, fill in this ticket and send it through your host’s or CDN’s private support, never a public issue or forum:

```text
Subject: One address for [hostname] fails certificate checks

We look after [hostname]. We tested two of its public addresses
from one computer, on port 443, with the hostname sent as SNI.

Passes: [address]
Checked: [UTC time]
Valid until: [UTC time]
Certificate SHA-256: [fingerprint]

Fails: [address]
Checked: [UTC time]
Reason: [reason and OpenSSL code]

A visitor saw [error code] at [time and time zone].

Which server answers at the failing address, and should it still
serve this hostname? If so, which certificate and chain does it
serve for that name, and when do they expire?
```

If the host says the failing address isn’t theirs, ask whoever runs the site’s DNS whether a record still points to it, and whether it should.

After any change, test both addresses again and ask the client to reload. A green run alone can’t confirm a fix.

## If the results aren’t split

Don’t send that ticket.

- **All VERIFIED:** your client may have reached a server you didn’t. Ask them to try mobile data. If only one network shows the warning, ask whoever runs it about DNS and TLS inspection. Browsers also have [their own rules](https://github.com/hal-boring-utils/check-expiry-action/blob/v1.3.0/README.md#what-it-checks), so go by the error code.
- **All NOT VERIFIED:** check this computer’s clock, then repeat on another computer and network.
- **Any UNKNOWN:** read the reason. “Connection refused”, “Network is unreachable” or a plain “timed out” means this computer couldn’t connect, so repeat from a network that can reach the address. A reason that names SSL or the handshake means it may have reached the address, but verified no certificate, so send the host that reason. Until a test completes, it’s neither a pass nor a fail.

Still failing or unclear? Send the host each address, result and UTC time, what the client saw and when, and what you couldn’t test. Name no cause, and ask which servers should answer for the hostname.

## Optional: the Boring Utils site-down prompt

Our [site-down prompt](https://boringutils.com/prompts/site-down.txt) asks an AI assistant [connected to our hosted checks](https://boringutils.com/expiry-watch#mcp) to check a hostname’s certificate and registration, say who to ask first and draft a ticket. It may not reach the address you tested.

**It shares the hostname** with your assistant’s provider and with us. Our checker connects to the site and [logs the name](https://boringutils.com/privacy), and we may ask the domain’s registry about it. Get permission first. Paste no secrets, nor the ticket above, and check the draft before you send it yourself.

Used this on a real client incident? [Tell us](https://boringutils.com/#note) which team it helped you contact or what step it saved. Please leave out the hostname, ticket and client details.
