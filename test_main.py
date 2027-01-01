"""main() end to end: action inputs in; the run log, annotations, job summary, outputs and exit code out.

The network is mocked. Every host, certificate, registry answer and date here is SYNTHETIC, made up
for these tests under reserved names (example.com and the .example and .test TLDs, RFC 2606; the
192.0.2.0/24 and 2001:db8::/32 documentation addresses, RFCs 5737 and 3849), or under a real public suffix (co.at, co.uk,
act.edu.au) where a test needs that suffix's shape. Each registry answer names the domain it is the
record of, as real ones do. Nothing is looked up for real.
Run from this folder: python3 -m unittest
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

import check_expiry as ce

NOW = datetime.now(timezone.utc)
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_expiry.py")

# SYNTHETIC: a stand-in for IANA's bootstrap file with made-up registries.
BOOTSTRAP = {
    "services": [
        [["com"], ["https://rdap.example.net/com/"]],
        [["example"], ["https://rdap.example.net/example/"]],
        [["at"], ["https://rdap.example.net/at/"]],
        [["uk"], ["https://rdap.example.net/uk/"]],
        [["au"], ["https://rdap.example.net/au/"]],
    ]
}
# What a registration row adds when the registry has no record of exactly the name listed. Never only
# 'domains': a registered domain without HTTPS would then fail a TLS check.
LIST_REGISTERED = (
    "if it's a subdomain, also list its registered domain (such as example.com for www.example.com) in 'domains', "
    "and in 'registration-only' too if that domain serves no HTTPS"
)
NOT_FOUND = f"Unknown: not found in the registry under this exact name; {LIST_REGISTERED}"
NOT_THIS_NAME = f"Unknown: the registry's answer is not a domain record for this exact name; {LIST_REGISTERED}"
# What a registration row says when the registry's expiration event gives a date the action can't read.
UNREADABLE = "Unknown: the registry's expiration event has no readable date"
# The certificate cell of a name in registration-only.
SKIPPED = "Skipped: no TLS check, because 'registration-only' lists this name"


def rdap_url(name: str) -> str:
    """The made-up registry URL for a domain, by its TLD."""
    return f"https://rdap.example.net/{name.rsplit('.', 1)[-1]}/domain/{name}"


def certificate(lifetime_days: float, left_days: float) -> dict:
    """SYNTHETIC: what getpeercert() returns for a certificate with this lifetime and time left."""
    not_after = NOW + timedelta(days=left_days)
    not_before = not_after - timedelta(days=lifetime_days)
    return {"notBefore": not_before.strftime("%b %d %H:%M:%S %Y GMT"), "notAfter": not_after.strftime("%b %d %H:%M:%S %Y GMT")}


def expiring(left_days: float) -> list[dict]:
    """SYNTHETIC: the RDAP events of a registration that expires in this many days."""
    expires = NOW + timedelta(days=left_days)
    return [{"eventAction": "expiration", "eventDate": expires.strftime("%Y-%m-%dT%H:%M:%SZ")}]


def registration(name: str, left_days: float, **names: str) -> tuple[int, dict]:
    """SYNTHETIC: a registry's RDAP record of the domain `name` (its ldhName), which expires in this
    many days. `names` adds a unicodeName."""
    return 200, {"objectClassName": "domain", "ldhName": name, **names, "events": expiring(left_days)}


def dated(name: str, event_date: object) -> tuple[int, dict]:
    """SYNTHETIC: a registry's RDAP record of the domain `name` whose expiration event gives this
    eventDate exactly as written, readable or not."""
    return 200, {"objectClassName": "domain", "ldhName": name, "events": [{"eventAction": "expiration", "eventDate": event_date}]}


def verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {message}")
    error.verify_code, error.verify_message = code, message
    return error


HEALTHY = certificate(90, 60.5)
EXAMPLE_COM = rdap_url("example.com")
# SYNTHETIC: every way a registration ends up unknown: the registry's answer (None: no registry for the
# ending) and what the row says when nothing requires the date.
UNKNOWN_DATES = {
    "gone.example": ((404, {}), NOT_FOUND),
    "refused.example": ((403, {}), f"Unknown: lookup failed: the registry answered HTTP 403; {LIST_REGISTERED}"),
    "limited.example": ((429, {}), "Unknown: lookup failed: the registry answered HTTP 429"),
    "busy.example": ((503, {}), "Unknown: lookup failed: the registry answered HTTP 503"),
    "slow.example": (TimeoutError("timed out"), "Unknown: lookup failed: timed out"),
    "garbled.example": ((200, b"<html>Service paused</html>"), "Unknown: lookup failed: the registry's answer is not RDAP JSON"),
    "other.example": (registration("example", 10.5), NOT_THIS_NAME),
    "quiet.example": ((200, {"objectClassName": "domain", "ldhName": "quiet.example"}), "Unknown: no expiry published by the registry"),
    # A past date with no offset: unreadable, so unknown, never expired.
    "zoneless.example": (dated("zoneless.example", "2020-01-01T00:00:00"), UNREADABLE),
    "local.test": (None, "Unknown: registration lookup unavailable for this ending"),
}


class FakeNetwork:
    """SYNTHETIC answers for TLS connections and HTTP requests, and a record of each one made.
    A host or URL without an answer raises KeyError, so an unexpected request fails the test."""

    def __init__(self, certs: dict, urls: dict, bootstrap: object = (200, BOOTSTRAP)) -> None:
        self.certs = certs  # host -> getpeercert() dict, or the exception the connection raises
        self.urls = {ce.BOOTSTRAP_URL: bootstrap, **urls}  # URL -> (status, JSON or bytes), or an exception
        self.connections: list[tuple[str, int]] = []
        self.requests: list[str] = []
        self.errors: list[urllib.error.HTTPError] = []  # each HTTPError raised; run() closes them after main()

    def create_connection(self, address, timeout=None):
        self.connections.append(address)
        answer = self.certs[address[0]]
        if isinstance(answer, OSError) and not isinstance(answer, ssl.SSLError):
            raise answer
        return contextlib.nullcontext()

    def create_default_context(self):
        return self

    def wrap_socket(self, sock, server_hostname):
        answer = self.certs[server_hostname]
        if isinstance(answer, BaseException):
            raise answer
        return FakeTLS(answer)

    def urlopen(self, request, timeout=None):
        self.requests.append(request.full_url)
        answer = self.urls[request.full_url]
        if isinstance(answer, BaseException):
            raise answer
        status, body = answer
        if status >= 400:
            self.errors.append(urllib.error.HTTPError(request.full_url, status, "synthetic", {}, io.BytesIO()))
            raise self.errors[-1]
        return FakeResponse(status, body if isinstance(body, bytes) else json.dumps(body).encode())


class FakeTLS(contextlib.nullcontext):
    def __init__(self, cert: dict) -> None:
        super().__init__(self)
        self.cert = cert

    def getpeercert(self) -> dict:
        return self.cert

    def version(self) -> str:
        return "TLSv1.3"


class FakeResponse(contextlib.nullcontext):
    def __init__(self, status: int, raw: bytes) -> None:
        super().__init__(self)
        self.status, self.raw = status, raw

    def read(self, limit: int = -1) -> bytes:
        return self.raw if limit < 0 else self.raw[:limit]


@contextlib.contextmanager
def network(fake: FakeNetwork):
    with mock.patch.object(ce.socket, "create_connection", fake.create_connection), mock.patch.object(
        ce.ssl, "create_default_context", fake.create_default_context
    ), mock.patch.object(ce.urllib.request, "urlopen", fake.urlopen):
        yield


def run(fake: FakeNetwork, **inputs: str) -> tuple[int, str, str, str]:
    """main() with these action inputs (cert_days= becomes INPUT_CERT_DAYS) on the fake network.
    Returns the exit code, the run log, the job summary and the step outputs."""
    with tempfile.TemporaryDirectory() as folder:
        summary, outputs = os.path.join(folder, "summary.md"), os.path.join(folder, "outputs")
        env = {"GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": outputs}
        env.update({f"INPUT_{name.upper()}": value for name, value in inputs.items()})
        log = io.StringIO()
        try:
            with mock.patch.dict(os.environ, env, clear=True), network(fake), contextlib.redirect_stdout(log):
                code = ce.main()
        finally:
            for error in fake.errors:
                error.close()
        return code, log.getvalue(), read(summary), read(outputs)


def read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


def table(summary: str) -> dict[str, tuple[str, str]]:
    """The summary's rows: host -> (certificate cell, registration cell)."""
    rows = {}
    for line in summary.splitlines():
        if line.startswith("| `"):
            host, cert, reg = (part.strip() for part in line.strip("|").split(" | "))
            rows[host.strip("`")] = (cert, reg)
    return rows


def commands(log: str) -> list[str]:
    """The lines of the log GitHub reads as workflow commands (it ignores leading spaces)."""
    return [line.strip() for line in log.splitlines() if line.strip().startswith("::")]


def beside_script(name: str) -> str:
    """A file published with the action, such as its README."""
    return read(os.path.join(os.path.dirname(SCRIPT), name))


def readme_examples() -> list[list[str]]:
    """The lines of each YAML example in the README, in order."""
    return [block.splitlines() for block in re.findall(r"^```yaml\n(.*?)^```$", beside_script("README.md"), re.MULTILINE | re.DOTALL)]


def readme_example(text: str) -> list[str]:
    """The lines of the README's one YAML example that has this text in it."""
    [example] = [lines for lines in readme_examples() if any(text in line for line in lines)]
    return example


def literal_block(example: list[str], key: str) -> str:
    """What GitHub passes for a literal block (`key: |`): its lines less their indentation, and one final newline."""
    at = [line.strip() for line in example].index(f"{key}: |")
    depth = len(example[at]) - len(example[at].lstrip())
    block = []
    for line in example[at + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= depth:
            break
        block.append(line)
    while block and not block[-1].strip():
        block.pop()
    margin = min(len(line) - len(line.lstrip()) for line in block if line.strip())
    return "".join(line[margin:] + "\n" for line in block)


class HealthyRun(unittest.TestCase):
    def test_the_readme_usage_example_reports_both_hosts(self):
        # The README's Usage example as written there, so the hosts a reader tries before replacing them
        # are the ones tested. The answers are SYNTHETIC, as above: nothing is looked up for real.
        domains = literal_block(readme_examples()[0], "domains")
        self.assertEqual(domains.splitlines(), ["example.com", "www.example.com"])
        fake = FakeNetwork(
            {"example.com": HEALTHY, "www.example.com": HEALTHY},
            {EXAMPLE_COM: registration("example.com", 400.5), rdap_url("www.example.com"): (404, {})},
        )
        code, log, summary, outputs = run(fake, domains=domains)
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        rows = table(summary)
        self.assertEqual(list(rows), ["example.com", "www.example.com"])
        self.assertTrue(all(cert.startswith("OK: expires ") for cert, _ in rows.values()), rows)
        self.assertTrue(rows["example.com"][1].startswith("OK: expires "), rows)
        self.assertEqual(rows["www.example.com"][1], NOT_FOUND)
        self.assertIn("0 failures, 0 warnings, 1 registration date unknown.", summary)
        self.assertEqual(fake.connections, [("example.com", 443), ("www.example.com", 443)])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, EXAMPLE_COM, rdap_url("www.example.com")])

    def test_reports_every_host_and_passes(self):
        # The guide's example. The registry has no record of www.example.com, as with real registries.
        fake = FakeNetwork(
            {"example.com": HEALTHY, "www.example.com": HEALTHY},
            {EXAMPLE_COM: registration("example.com", 400.5), rdap_url("www.example.com"): (404, {})},
        )
        code, log, summary, outputs = run(fake, domains="example.com\nwww.example.com")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        rows = table(summary)
        self.assertEqual(list(rows), ["example.com", "www.example.com"])
        self.assertTrue(rows["example.com"][0].startswith("OK: expires "), rows)
        self.assertIn("(60 days left), 90-day certificate, TLS 1.3", rows["example.com"][0])
        self.assertTrue(rows["example.com"][1].startswith("OK: expires "), rows)
        self.assertTrue(rows["www.example.com"][0].startswith("OK: expires "), rows)
        self.assertEqual(rows["www.example.com"][1], NOT_FOUND)
        self.assertIn("0 failures, 0 warnings, 1 registration date unknown.", summary)
        self.assertEqual(fake.connections, [("example.com", 443), ("www.example.com", 443)])
        # One bootstrap fetch per run, one lookup per host, under its own name.
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, EXAMPLE_COM, rdap_url("www.example.com")])


class Warnings(unittest.TestCase):
    def test_fail_the_step_only_when_asked(self):
        fake = FakeNetwork({"example.com": certificate(64, 5.5)}, {EXAMPLE_COM: registration("example.com", 400.5)})
        code, log, summary, outputs = run(fake, domains="example.com")
        self.assertEqual(code, 1)
        self.assertEqual(outputs, "warnings=1\nfailures=0\n")
        self.assertEqual(len(commands(log)), 1)
        self.assertTrue(commands(log)[0].startswith("::warning title=Certificate example.com::expires "))
        self.assertIn("warns under 8 days", table(summary)["example.com"][0])

        code, _, _, outputs = run(fake, domains="example.com", fail_on_warning="False")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=1\nfailures=0\n")

    def test_shared_input_counts_once_and_subdomains_never_borrow_a_registration(self):
        # One domain written four ways and one international name written two ways, plus two
        # subdomains of the first. Both registrations warn; the subdomains are unknown, not warned.
        entries = "example.com, https://WWW.Example.com/login, EXAMPLE.COM., api.example.com\nbücher.example xn--bcher-kva.example http://example.com:8080/"
        hosts = ("example.com", "www.example.com", "api.example.com", "xn--bcher-kva.example")
        fake = FakeNetwork(
            {host: HEALTHY for host in hosts},
            {
                EXAMPLE_COM: registration("example.com", 10.5),
                rdap_url("www.example.com"): (404, {}),
                rdap_url("api.example.com"): (404, {}),
                rdap_url("xn--bcher-kva.example"): registration("xn--bcher-kva.example", 12.5, unicodeName="bücher.example"),
            },
        )
        code, log, summary, outputs = run(fake, domains=entries)
        self.assertEqual(code, 1)
        self.assertEqual(outputs, "warnings=2\nfailures=0\n")
        warned = [line.split("::")[1] for line in commands(log)]
        self.assertEqual(warned, ["warning title=Domain example.com", "warning title=Domain xn--bcher-kva.example"])
        rows = table(summary)
        self.assertEqual(list(rows), list(hosts))
        self.assertTrue(rows["example.com"][1].startswith("Warning: expires "), rows)
        self.assertTrue(rows["xn--bcher-kva.example"][1].startswith("Warning: expires "), rows)
        self.assertEqual((rows["www.example.com"][1], rows["api.example.com"][1]), (NOT_FOUND, NOT_FOUND))
        self.assertIn("0 failures, 2 warnings, 2 registration dates unknown.", summary)
        self.assertEqual(fake.connections, [(host, 443) for host in hosts])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in hosts])


class NetworkFailures(unittest.TestCase):
    def test_a_certificate_that_cannot_be_checked_fails_and_is_never_called_expired(self):
        certs = {
            "gone.example.com": socket.gaierror(-2, "Name or service not known"),
            "slow.example.com": TimeoutError("timed out"),
            "closed.example.com": ConnectionRefusedError(111, "Connection refused"),
            "self.example.com": verify_error(19, "self-signed certificate in certificate chain"),
            "old.example.com": verify_error(10, "certificate has expired"),
        }
        fake = FakeNetwork(certs, {rdap_url(host): (404, {}) for host in certs})
        code, log, summary, outputs = run(fake, domains=" ".join(certs))
        self.assertEqual(code, 1)
        self.assertEqual(outputs, "warnings=0\nfailures=5\n")
        rows = table(summary)
        self.assertEqual(rows["gone.example.com"][0], "Failure: could not check: DNS lookup failed (Name or service not known)")
        self.assertEqual(rows["slow.example.com"][0], "Failure: could not check: no TLS answer on port 443 within 10 s")
        self.assertEqual(rows["closed.example.com"][0], "Failure: could not check: connection refused on port 443")
        self.assertEqual(rows["self.example.com"][0], "Failure: not trusted: self-signed certificate in certificate chain")
        self.assertEqual(rows["old.example.com"][0], "Failure: not trusted: certificate has expired")
        self.assertEqual([host for host, (cert, _) in rows.items() if "expired" in cert], ["old.example.com"])
        self.assertEqual(len([line for line in commands(log) if line.startswith("::error title=Certificate ")]), 5)

    def test_registry_trouble_is_unknown_and_never_fails_the_run(self):
        names = ("gone.example", "refused.example", "busy.example", "garbled.example", "quiet.example", "broken.example", "local.test")
        fake = FakeNetwork(
            {name: HEALTHY for name in names},
            {
                rdap_url("gone.example"): (404, {}),
                rdap_url("refused.example"): (400, {}),
                rdap_url("busy.example"): (503, {}),
                rdap_url("garbled.example"): (200, b"<html>Service paused</html>"),
                rdap_url("quiet.example"): (200, {"objectClassName": "domain", "ldhName": "quiet.example", "events": []}),
                rdap_url("broken.example"): http.client.IncompleteRead(b"{"),
            },
        )
        code, log, summary, outputs = run(fake, domains=" ".join(names))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        registrations = {host: reg for host, (_, reg) in table(summary).items()}
        self.assertEqual(
            registrations,
            {
                "gone.example": NOT_FOUND,
                "refused.example": f"Unknown: lookup failed: the registry answered HTTP 400; {LIST_REGISTERED}",
                "busy.example": "Unknown: lookup failed: the registry answered HTTP 503",
                "garbled.example": "Unknown: lookup failed: the registry's answer is not RDAP JSON",
                "quiet.example": "Unknown: no expiry published by the registry",
                "broken.example": "Unknown: lookup failed: IncompleteRead(1 bytes read)",
                "local.test": "Unknown: registration lookup unavailable for this ending",
            },
        )
        self.assertIn("0 failures, 0 warnings, 7 registration dates unknown.", summary)

    def test_a_rate_limit_is_unknown_without_advice_about_subdomains(self):
        # 429 asks for fewer requests; it says nothing about whether the name is registered.
        fake = FakeNetwork({"example.com": HEALTHY}, {EXAMPLE_COM: (429, {})})
        code, log, summary, outputs = run(fake, domains="example.com")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        self.assertEqual(table(summary)["example.com"][1], "Unknown: lookup failed: the registry answered HTTP 429")

    def test_an_unreachable_bootstrap_file_is_fetched_once_and_reported(self):
        outage = urllib.error.URLError(TimeoutError("timed out"))
        fake = FakeNetwork({"example.com": HEALTHY, "example.test": HEALTHY}, {}, bootstrap=outage)
        code, _, summary, outputs = run(fake, domains="example.com example.test")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        reason = "Unknown: not checked: IANA's RDAP bootstrap file is unavailable (timed out)"
        self.assertEqual([reg for _, reg in table(summary).values()], [reason, reason])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL])


class ExactNames(unittest.TestCase):
    """Each host's registration is looked up under exactly its own name, never a guessed parent,
    and only the registry's record of that same name counts. Before, shop.example.co.at was
    looked up as co.at and reported with co.at's date."""

    def test_a_name_under_co_at_never_gets_the_date_of_co_at(self):
        hosts = ("example.co.at", "shop.example.co.at")
        fake = FakeNetwork(
            {host: HEALTHY for host in hosts},
            {
                # The registry keeps a record of co.at itself, which expires soon. It isn't the user's.
                rdap_url("co.at"): registration("co.at", 10.5),
                rdap_url("example.co.at"): registration("example.co.at", 400.5),
                rdap_url("shop.example.co.at"): (404, {}),
            },
        )
        code, log, summary, outputs = run(fake, domains=" ".join(hosts))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        rows = table(summary)
        self.assertTrue(rows["example.co.at"][1].startswith("OK: expires "), rows)
        self.assertEqual(rows["shop.example.co.at"][1], NOT_FOUND)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in hosts])

    def test_com_and_co_uk_names_are_looked_up_as_listed(self):
        hosts = ("example.com", "www.example.com", "example.co.uk", "www.example.co.uk")
        fake = FakeNetwork(
            {host: HEALTHY for host in hosts},
            {
                # Some registries write the name in upper case; it is still the same name.
                EXAMPLE_COM: registration("EXAMPLE.COM", 400.5),
                rdap_url("www.example.com"): (404, {}),
                rdap_url("example.co.uk"): registration("example.co.uk", 10.5),
                rdap_url("www.example.co.uk"): (404, {}),
            },
        )
        code, log, summary, outputs = run(fake, domains=" ".join(hosts), fail_on_warning="false")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=1\nfailures=0\n")
        self.assertEqual([line.split("::")[1] for line in commands(log)], ["warning title=Domain example.co.uk"])
        rows = table(summary)
        self.assertTrue(rows["example.com"][1].startswith("OK: expires "), rows)
        self.assertTrue(rows["example.co.uk"][1].startswith("Warning: expires "), rows)
        self.assertEqual((rows["www.example.com"][1], rows["www.example.co.uk"][1]), (NOT_FOUND, NOT_FOUND))
        self.assertIn("0 failures, 1 warning, 2 registration dates unknown.", summary)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in hosts])

    def test_names_under_deeper_public_suffixes_are_looked_up_as_listed(self):
        # act.edu.au is a public suffix of three labels: schools register names under it.
        hosts = ("example.act.edu.au", "www.example.act.edu.au")
        fake = FakeNetwork(
            {host: HEALTHY for host in hosts},
            {
                rdap_url("act.edu.au"): registration("act.edu.au", 5.5),
                rdap_url("example.act.edu.au"): registration("example.act.edu.au", 400.5),
                rdap_url("www.example.act.edu.au"): (404, {}),
            },
        )
        code, log, summary, outputs = run(fake, domains=" ".join(hosts))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        rows = table(summary)
        self.assertTrue(rows["example.act.edu.au"][1].startswith("OK: expires "), rows)
        self.assertEqual(rows["www.example.act.edu.au"][1], NOT_FOUND)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in hosts])

    def test_international_names_are_looked_up_in_their_xn_form(self):
        fake = FakeNetwork(
            {"xn--bcher-kva.example": HEALTHY, "shop.xn--bcher-kva.example": HEALTHY, "xn--caf-dma.example": HEALTHY},
            {
                rdap_url("xn--bcher-kva.example"): registration("XN--BCHER-KVA.EXAMPLE", 400.5, unicodeName="bücher.example"),
                rdap_url("shop.xn--bcher-kva.example"): (404, {}),
                # A registry that gives only the Unicode name.
                rdap_url("xn--caf-dma.example"): (200, {"objectClassName": "domain", "unicodeName": "café.example", "events": expiring(400.5)}),
            },
        )
        code, _, summary, outputs = run(fake, domains="BÜCHER.example shop.bücher.example café.example")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        rows = table(summary)
        self.assertEqual(list(rows), ["xn--bcher-kva.example", "shop.xn--bcher-kva.example", "xn--caf-dma.example"])
        self.assertTrue(rows["xn--bcher-kva.example"][1].startswith("OK: expires "), rows)
        self.assertTrue(rows["xn--caf-dma.example"][1].startswith("OK: expires "), rows)
        self.assertEqual(rows["shop.xn--bcher-kva.example"][1], NOT_FOUND)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in rows])

    def test_an_answer_for_another_name_or_no_name_is_unknown_and_never_warns(self):
        # Every record here expires in 10.5 days and would warn if it were taken as the host's.
        answers = {
            # The registry answers with the record of a public suffix, or of the parent domain.
            "shop.example.co.at": registration("co.at", 10.5),
            "www.example.com": registration("example.com", 10.5),
            # faß.example's record, which IDNA 2003 would read as fass.example.
            "fass.example": registration("xn--fa-hia.example", 10.5, unicodeName="faß.example"),
            # Not a domain record, or one that names no domain.
            "ns.example": (200, {"objectClassName": "nameserver", "ldhName": "ns.example", "events": expiring(10.5)}),
            "nameless.example": (200, {"objectClassName": "domain", "events": expiring(10.5)}),
            "classless.example": (200, {"ldhName": "classless.example", "events": expiring(10.5)}),
        }
        fake = FakeNetwork({host: HEALTHY for host in answers}, {rdap_url(host): answer for host, answer in answers.items()})
        code, log, summary, outputs = run(fake, domains=" ".join(answers))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        self.assertEqual({host: reg for host, (_, reg) in table(summary).items()}, {host: NOT_THIS_NAME for host in answers})
        self.assertIn("0 failures, 0 warnings, 6 registration dates unknown.", summary)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in answers])


class RequiredRegistrations(unittest.TestCase):
    """require-registration lists the names whose registration must have a date the action can read.
    Unknown fails for those names and no others, and is never called expired."""

    def test_an_unknown_required_date_fails_with_its_reason_whatever_fail_on_warning_says(self):
        answers = UNKNOWN_DATES
        urls = {rdap_url(host): answer for host, (answer, _) in answers.items() if answer is not None}
        without = FakeNetwork({host: HEALTHY for host in answers}, urls)
        code, _, summary, outputs = run(without, domains=" ".join(answers))
        self.assertEqual((code, outputs), (0, "warnings=0\nfailures=0\n"))
        self.assertEqual({host: reg for host, (_, reg) in table(summary).items()}, {host: reason for host, (_, reason) in answers.items()})
        for fail_on_warning in ("true", "false"):
            with self.subTest(fail_on_warning=fail_on_warning):
                fake = FakeNetwork({host: HEALTHY for host in answers}, urls)
                code, log, summary, outputs = run(
                    fake, domains=" ".join(answers), require_registration="\n".join(answers), fail_on_warning=fail_on_warning
                )
                self.assertEqual(code, 1)
                self.assertEqual(outputs, "warnings=0\nfailures=10\n")
                self.assertEqual(len(commands(log)), len(answers), log)
                rows = table(summary)
                for (host, (_, unknown)), command in zip(answers.items(), commands(log)):
                    reason = unknown.removeprefix("Unknown: ")
                    said = f"expiry date unknown, and 'require-registration' lists this name: {reason}"
                    self.assertTrue(command.startswith(f"::error title=Domain {host}::{said}"), command)
                    self.assertTrue(rows[host][1].startswith(f"Failure: {said}"), rows[host])
                    self.assertIn(f"  registration: Failure: {said}", log)
                    self.assertTrue(rows[host][0].startswith("OK: expires "), rows[host])
                self.assertNotIn("expired", log + summary)
                # Each is one failure, and its date is still one the run couldn't read.
                self.assertIn("10 failures, 0 warnings, 10 registration dates unknown.", summary)
                self.assertIn("10 failures, 0 warnings, 10 registration dates unknown.", log)
                # Requiring a date asks the network nothing more.
                self.assertEqual((fake.connections, fake.requests), (without.connections, without.requests))

    def test_a_bootstrap_outage_fails_a_required_name_and_only_that_one(self):
        outage = urllib.error.URLError(TimeoutError("timed out"))
        fake = FakeNetwork({"example.com": HEALTHY, "www.example.com": HEALTHY}, {}, bootstrap=outage)
        code, log, summary, outputs = run(fake, domains="example.com www.example.com", require_registration="example.com", fail_on_warning="false")
        self.assertEqual((code, outputs), (1, "warnings=0\nfailures=1\n"))
        reason = "not checked: IANA's RDAP bootstrap file is unavailable (timed out)"
        said = f"expiry date unknown, and 'require-registration' lists this name: {reason}"
        self.assertEqual(commands(log), [f"::error title=Domain example.com::{said}"])
        self.assertEqual([reg for _, reg in table(summary).values()], [f"Failure: {said}", f"Unknown: {reason}"])
        self.assertIn("1 failure, 0 warnings, 2 registration dates unknown.", summary)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL])

    def test_a_required_subdomain_is_told_to_require_its_registered_domain_instead(self):
        # Listing example.com as well, all the usual note asks for, would leave this name failing every run.
        fake = FakeNetwork({"www.example.com": HEALTHY}, {rdap_url("www.example.com"): (404, {})})
        code, _, summary, _ = run(fake, domains="www.example.com", require_registration="www.example.com")
        self.assertEqual(code, 1)
        advice = (
            f"{LIST_REGISTERED}; only if this name is a subdomain listed in error, name that domain in 'require-registration' "
            "instead of this name; if it's a registered domain, keep it listed and check with its registrar"
        )
        self.assertTrue(table(summary)["www.example.com"][1].endswith(advice), summary)

    def test_known_dates_and_names_not_listed_are_judged_as_before(self):
        # SYNTHETIC: one required name for each known date, and one unknown name nobody required.
        dates = {"fine.example": 400.5, "soon.example": 10.5, "past.example": -3.5}
        hosts = [*dates, "other.example"]
        urls = {rdap_url(host): registration(host, days) for host, days in dates.items()}
        urls[rdap_url("other.example")] = (503, {})
        passed = f"{NOW - timedelta(days=3.5):%Y-%m-%dT%H:%M:%S}Z"
        logs = []
        for required in ("", " ".join(dates)):
            with self.subTest(required=required):
                fake = FakeNetwork({host: HEALTHY for host in hosts}, urls)
                code, log, summary, outputs = run(fake, domains=" ".join(hosts), require_registration=required)
                self.assertEqual((code, outputs), (1, "warnings=1\nfailures=1\n"))
                self.assertEqual(
                    table(summary)["past.example"][1],
                    f"Failure: registry expiry date passed {passed}; confirm renewal with registrar now",
                )
                self.assertEqual(table(summary)["other.example"][1], "Unknown: lookup failed: the registry answered HTTP 503")
                self.assertIn("1 failure, 1 warning, 1 registration date unknown.", summary)
                logs.append((log, summary))
        self.assertEqual(logs[0], logs[1])
        # A required name that only warns still passes when warnings may.
        fake = FakeNetwork({"soon.example": HEALTHY}, urls)
        code, _, _, outputs = run(fake, domains="soon.example", require_registration="soon.example", fail_on_warning="false")
        self.assertEqual((code, outputs), (0, "warnings=1\nfailures=0\n"))

    def test_an_unknown_required_date_and_a_failed_certificate_are_two_failures(self):
        fake = FakeNetwork({"example.com": ConnectionRefusedError(111, "Connection refused")}, {EXAMPLE_COM: (503, {})})
        code, log, summary, outputs = run(fake, domains="example.com", require_registration="example.com")
        self.assertEqual((code, outputs), (1, "warnings=0\nfailures=2\n"))
        self.assertEqual([line.split("::")[1] for line in commands(log)], ["error title=Certificate example.com", "error title=Domain example.com"])
        self.assertIn("2 failures, 0 warnings, 1 registration date unknown.", summary)

    def test_omitted_or_empty_changes_nothing(self):
        hosts = {"example.com": HEALTHY, "192.0.2.10": HEALTHY}
        results = []
        blank = [{name: value} for name in ("require_registration", "registration_only") for value in ("", " \n\t\n")]
        for inputs in ({}, *blank):
            fake = FakeNetwork(hosts, {EXAMPLE_COM: (503, {})})
            results.append((run(fake, domains=" ".join(hosts), **inputs), fake.connections, fake.requests))
        (code, log, summary, outputs), _, _ = results[0]
        self.assertEqual((code, outputs, commands(log)), (0, "warnings=0\nfailures=0\n", []))
        self.assertEqual(table(summary)["example.com"][1], "Unknown: lookup failed: the registry answered HTTP 503")
        self.assertIn("0 failures, 0 warnings, 1 registration date unknown.", summary)
        self.assertEqual(results[1:], [results[0]] * len(blank))

    def test_the_same_name_written_another_way_is_the_name_domains_lists(self):
        cases = {
            "capitals and one final dot": ("example.com", "EXAMPLE.Com.", "example.com"),
            "a name domains gives as a URL": ("https://user@Example.com:8443/login?next=/", "example.com", "example.com"),
            "repeats, commas and lines": ("example.com", "example.com, example.com.,\n\nEXAMPLE.COM\r\n", "example.com"),
            "xn-- for a Unicode name": ("bücher.example", "XN--BCHER-KVA.example", "xn--bcher-kva.example"),
            "Unicode for an xn-- name": ("xn--bcher-kva.example", "BÜCHER.example.", "xn--bcher-kva.example"),
            "the xn-- form of an ambiguous name": ("xn--fa-hia.example", "xn--fa-hia.example", "xn--fa-hia.example"),
        }
        for named, (domains, required, host) in cases.items():
            with self.subTest(named):
                fake = FakeNetwork({host: HEALTHY}, {rdap_url(host): (503, {})})
                code, log, _, outputs = run(fake, domains=domains, require_registration=required)
                self.assertEqual((code, outputs), (1, "warnings=0\nfailures=1\n"), log)
                self.assertEqual(len(commands(log)), 1, log)
                self.assertTrue(commands(log)[0].startswith(f"::error title=Domain {host}::expiry date unknown"), log)
                self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, rdap_url(host)])

    def test_the_readme_example_fails_when_the_date_is_unknown_and_passes_when_it_is_known(self):
        example = readme_example("require-registration:")
        required = [line.split(":", 1)[1].strip() for line in example if line.strip().startswith("require-registration:")]
        self.assertEqual(required, ["example.com"])
        domains = literal_block(example, "domains")
        self.assertEqual(domains.splitlines(), ["example.com", "www.example.com"])
        for answer, expected in ((registration("example.com", 400.5), (0, "warnings=0\nfailures=0\n")), ((503, {}), (1, "warnings=0\nfailures=1\n"))):
            fake = FakeNetwork({host: HEALTHY for host in domains.split()}, {EXAMPLE_COM: answer, rdap_url("www.example.com"): (404, {})})
            code, _, _, outputs = run(fake, domains=domains, require_registration=required[0])
            self.assertEqual((code, outputs), expected)


class RegistrationOnly(unittest.TestCase):
    """registration-only lists the names in domains that serve no HTTPS: their registration is checked
    and their certificate isn't. Every other name keeps both checks."""

    def test_a_registered_domain_without_https_passes_on_its_registration_alone(self):
        # SYNTHETIC: a client's site answers on www. Its registered domain refuses port 443, and only
        # that name has a registry record, so an agency has to list both to watch both dates.
        hosts = ("www.example.com", "example.com")
        certs = {"www.example.com": HEALTHY, "example.com": ConnectionRefusedError(111, "Connection refused")}
        urls = {rdap_url("www.example.com"): (404, {}), EXAMPLE_COM: registration("example.com", 400.5)}
        lookups = [ce.BOOTSTRAP_URL, rdap_url("www.example.com"), EXAMPLE_COM]

        # Without the input, the refused connection still fails the run.
        fake = FakeNetwork(certs, urls)
        code, log, summary, outputs = run(fake, domains="\n".join(hosts))
        self.assertEqual((code, outputs), (1, "warnings=0\nfailures=1\n"))
        self.assertEqual(commands(log), ["::error title=Certificate example.com::could not check: connection refused on port 443"])
        without = table(summary)
        self.assertEqual(without["example.com"][0], "Failure: could not check: connection refused on port 443")
        self.assertEqual(fake.connections, [(host, 443) for host in hosts])
        self.assertEqual(fake.requests, lookups)

        fake = FakeNetwork(certs, urls)
        code, log, summary, outputs = run(fake, domains="\n".join(hosts), registration_only="example.com")
        self.assertEqual((code, outputs), (0, "warnings=0\nfailures=0\n"), log)
        self.assertEqual(commands(log), [])
        rows = table(summary)
        self.assertEqual(list(rows), list(hosts))
        # Said as skipped, never as OK: nobody looked at this certificate.
        self.assertTrue(rows["example.com"][0].startswith("Skipped: "), rows)
        self.assertIn("\n  certificate: Skipped: ", log)
        self.assertTrue(rows["example.com"][1].startswith("OK: expires "), rows)
        # www.example.com, and the registration of both names, read exactly as they did without it.
        self.assertTrue(rows["www.example.com"][0].startswith("OK: expires "), rows)
        self.assertEqual(rows["www.example.com"], without["www.example.com"])
        self.assertEqual(rows["www.example.com"][1], NOT_FOUND)
        self.assertEqual(rows["example.com"][1], without["example.com"][1])
        self.assertIn("0 failures, 0 warnings, 1 registration date unknown.", summary)
        # Not connected to at all, rather than connected to and forgiven.
        self.assertEqual(fake.connections, [("www.example.com", 443)])
        self.assertEqual(fake.requests, lookups)

    # Below, a registration-only name gets no TLS answer unless a test says so, so connecting to one
    # raises KeyError and fails the test.

    def test_the_readme_example_passes_and_fails_when_the_date_is_unknown(self):
        example = readme_example("registration-only:")
        only = [line.split(":", 1)[1].strip() for line in example if line.strip().startswith("registration-only:")]
        self.assertEqual(only, ["example.com"])
        domains = literal_block(example, "domains")
        self.assertEqual(domains.splitlines(), ["www.example.com", "example.com"])
        for answer, expected in ((registration("example.com", 400.5), (0, "warnings=0\nfailures=0\n")), ((503, {}), (1, "warnings=0\nfailures=1\n"))):
            fake = FakeNetwork({"www.example.com": HEALTHY}, {EXAMPLE_COM: answer, rdap_url("www.example.com"): (404, {})})
            code, _, _, outputs = run(fake, domains=domains, registration_only=only[0])
            self.assertEqual((code, outputs), expected)

    def test_an_unknown_date_fails_whatever_fail_on_warning_says(self):
        # The registration is the only thing checked for these names, so unknown would hide everything.
        urls = {rdap_url(host): answer for host, (answer, _) in UNKNOWN_DATES.items() if answer is not None}
        for fail_on_warning in ("true", "false"):
            with self.subTest(fail_on_warning=fail_on_warning):
                fake = FakeNetwork({}, urls)
                code, log, summary, outputs = run(
                    fake, domains=" ".join(UNKNOWN_DATES), registration_only="\n".join(UNKNOWN_DATES), fail_on_warning=fail_on_warning
                )
                self.assertEqual((code, outputs), (1, "warnings=0\nfailures=10\n"))
                self.assertEqual(len(commands(log)), len(UNKNOWN_DATES), log)
                rows = table(summary)
                for (host, (_, unknown)), command in zip(UNKNOWN_DATES.items(), commands(log)):
                    said = f"expiry date unknown, and 'registration-only' lists this name: {unknown.removeprefix('Unknown: ')}"
                    self.assertTrue(command.startswith(f"::error title=Domain {host}::{said}"), command)
                    self.assertTrue(rows[host][1].startswith(f"Failure: {said}"), rows[host])
                    self.assertEqual(rows[host][0], SKIPPED)
                self.assertEqual(log.count(f"  certificate: {SKIPPED}\n"), len(UNKNOWN_DATES))
                # Never blamed on an input nobody set, and never called expired.
                self.assertNotIn("require-registration", log + summary)
                self.assertNotIn("expired", log + summary)
                self.assertIn("10 failures, 0 warnings, 10 registration dates unknown.", summary)
                self.assertEqual(fake.connections, [])
                self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, *urls])

    def test_each_failure_names_the_inputs_that_require_the_date_and_counts_once(self):
        lists = {
            "required.example": "'require-registration' lists",
            "only.example": "'registration-only' lists",
            "both.example": "'require-registration' and 'registration-only' list",
        }
        hosts = [*lists, "neither.example"]
        certs = {"required.example": HEALTHY, "neither.example": HEALTHY}
        reason = "lookup failed: the registry answered HTTP 429"
        inputs = {"domains": " ".join(hosts), "require_registration": "required.example both.example", "registration_only": "only.example both.example"}
        fake = FakeNetwork(certs, {rdap_url(host): (429, {}) for host in hosts})
        code, log, summary, outputs = run(fake, **inputs)
        self.assertEqual((code, outputs), (1, "warnings=0\nfailures=3\n"))
        said = {host: f"expiry date unknown, and {listed} this name: {reason}" for host, listed in lists.items()}
        self.assertEqual(commands(log), [f"::error title=Domain {host}::{text}" for host, text in said.items()])
        rows = table(summary)
        self.assertEqual({host: reg for host, (_, reg) in rows.items()}, {**{host: f"Failure: {text}" for host, text in said.items()}, "neither.example": f"Unknown: {reason}"})
        self.assertEqual([host for host, (cert, _) in rows.items() if cert == SKIPPED], ["only.example", "both.example"])
        self.assertIn("3 failures, 0 warnings, 4 registration dates unknown.", summary)
        self.assertEqual(fake.connections, [(host, 443) for host in certs])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in hosts])

        fake = FakeNetwork(certs, {rdap_url(host): registration(host, 400.5) for host in hosts})
        code, log, _, outputs = run(fake, **inputs)
        self.assertEqual((code, outputs, commands(log)), (0, "warnings=0\nfailures=0\n", []))

    def test_a_passed_registry_date_fails_and_one_close_to_expiring_warns(self):
        dates = {"past.example": -3.5, "soon.example": 10.5}
        passed = f"{NOW - timedelta(days=3.5):%Y-%m-%dT%H:%M:%S}Z"
        urls = {rdap_url(host): registration(host, days) for host, days in dates.items()}
        code, log, summary, outputs = run(FakeNetwork({}, urls), domains=" ".join(dates), registration_only=" ".join(dates), fail_on_warning="false")
        self.assertEqual((code, outputs), (1, "warnings=1\nfailures=1\n"))
        self.assertEqual([line.split("::")[1] for line in commands(log)], ["error title=Domain past.example", "warning title=Domain soon.example"])
        rows = table(summary)
        self.assertEqual(rows["past.example"][1], f"Failure: registry expiry date passed {passed}; confirm renewal with registrar now")
        self.assertTrue(rows["soon.example"][1].startswith("Warning: expires "), rows)
        for fail_on_warning, expected in (("true", 1), ("false", 0)):
            with self.subTest(fail_on_warning=fail_on_warning):
                code, _, _, outputs = run(FakeNetwork({}, urls), domains="soon.example", registration_only="soon.example", fail_on_warning=fail_on_warning)
                self.assertEqual((code, outputs), (expected, "warnings=1\nfailures=0\n"))

    def test_a_name_written_other_ways_is_skipped_looked_up_and_counted_once(self):
        bucher = "xn--bcher-kva.example"
        fake = FakeNetwork({}, {EXAMPLE_COM: registration("example.com", 10.5), rdap_url(bucher): (503, {})})
        code, _, summary, outputs = run(
            fake,
            domains="https://Example.com:8443/login, example.com. EXAMPLE.COM\nbücher.example xn--bcher-kva.example",
            registration_only="EXAMPLE.Com., example.com,\nexample.com\nXN--BCHER-KVA.example BÜCHER.example",
        )
        self.assertEqual((code, outputs), (1, "warnings=1\nfailures=1\n"))
        self.assertEqual([(host, cert) for host, (cert, _) in table(summary).items()], [("example.com", SKIPPED), (bucher, SKIPPED)])
        self.assertEqual(fake.connections, [])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, EXAMPLE_COM, rdap_url(bucher)])

    def test_only_that_exact_name_is_skipped_so_a_bad_certificate_on_www_still_fails(self):
        certs = {"www.example.com": verify_error(10, "certificate has expired"), "shop.example.com": HEALTHY}
        urls = {EXAMPLE_COM: registration("example.com", 400.5), **{rdap_url(host): (404, {}) for host in certs}}
        fake = FakeNetwork(certs, urls)
        code, log, summary, outputs = run(
            fake, domains="www.example.com example.com shop.example.com", registration_only="example.com", fail_on_warning="false"
        )
        self.assertEqual((code, outputs), (1, "warnings=0\nfailures=1\n"))
        self.assertEqual(commands(log), ["::error title=Certificate www.example.com::not trusted: certificate has expired"])
        rows = table(summary)
        self.assertEqual(rows["www.example.com"][0], "Failure: not trusted: certificate has expired")
        self.assertEqual(rows["example.com"][0], SKIPPED)
        self.assertTrue(rows["shop.example.com"][0].startswith("OK: expires "), rows)
        self.assertEqual(fake.connections, [(host, 443) for host in certs])

    def test_a_name_not_found_comes_out_only_if_it_is_a_subdomain_listed_in_error(self):
        # The action never guesses which names are registered, so a bare domain whose registration is
        # gone gets the same words as www. They must never tell its owner to stop checking it.
        advice = (
            f"{LIST_REGISTERED}; only if this name is a subdomain listed in error, take this name out of 'registration-only', "
            "and out of 'domains' too if it serves no HTTPS; if it's a registered domain, keep it listed and check with its registrar"
        )
        for host in ("www.example.com", "example.com"):
            with self.subTest(host):
                fake = FakeNetwork({}, {rdap_url(host): (404, {})})
                code, _, summary, _ = run(fake, domains=host, registration_only=host)
                self.assertEqual(code, 1)
                self.assertTrue(table(summary)[host][1].endswith(advice), summary)


class RegistryDates(unittest.TestCase):
    """A registration fails only on an expiry date the action can read as an RFC 3339 date-time. Any
    other date is unknown, so a malformed answer can't fail a run or put a made-up date in the report."""

    def test_an_unreadable_expiry_date_is_unknown_and_never_fails_the_run(self):
        # SYNTHETIC eventDates this action can't read as RFC 3339 date-times. Read leniently, the past
        # ones would fail a registration nobody saw expire, and the zoneless one would warn.
        soon = NOW + timedelta(days=10)
        dates = {
            "dateonly.example": "2020-01-01",
            "zoneless.example": soon.strftime("%Y-%m-%dT%H:%M:%S"),
            "minutes.example": "2020-01-01T00:00Z",
            "week.example": "2020-W01-3T00:00:00Z",
            "offset.example": "2020-01-01T00:00:00+01:60",
            "spaced.example": " 2020-01-01T00:00:00Z",
            "leap.example": "2016-12-31T23:59:60Z",
            "number.example": 20200101,
        }
        fake = FakeNetwork({host: HEALTHY for host in dates}, {rdap_url(host): dated(host, date) for host, date in dates.items()})
        code, log, summary, outputs = run(fake, domains=" ".join(dates))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        self.assertEqual(log.count(f"  registration: {UNREADABLE}\n"), len(dates))
        rows = table(summary)
        self.assertEqual(list(rows), list(dates))
        self.assertTrue(all(cert.startswith("OK: expires ") for cert, _ in rows.values()), rows)
        self.assertEqual({host: reg for host, (_, reg) in rows.items()}, {host: UNREADABLE for host in dates})
        self.assertIn("0 failures, 0 warnings, 8 registration dates unknown.", summary)
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL] + [rdap_url(host) for host in dates])

    def test_a_readable_expiry_date_in_the_past_still_fails(self):
        # SYNTHETIC RFC 3339 date-times in the forms this reads: upper or lower case, a fraction
        # longer than microseconds, and offsets east and west of UTC.
        upper, lower, east, west = (NOW - timedelta(days=days) for days in (3.5, 2.5, 1.5, 4.5))
        dates = {
            "upper.example": upper.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lower.example": lower.strftime("%Y-%m-%dt%H:%M:%S.654321789z"),
            "east.example": east.astimezone(timezone(timedelta(hours=5, minutes=30))).strftime("%Y-%m-%dT%H:%M:%S+05:30"),
            "west.example": west.astimezone(timezone(timedelta(hours=-8))).strftime("%Y-%m-%dT%H:%M:%S-08:00"),
        }
        # Each shown in UTC with the seconds the registry gave, and lower.example's fraction cut to microseconds.
        shown = {
            "upper.example": f"{upper:%Y-%m-%dT%H:%M:%S}Z",
            "lower.example": f"{lower:%Y-%m-%dT%H:%M:%S}.654321Z",
            "east.example": f"{east:%Y-%m-%dT%H:%M:%S}Z",
            "west.example": f"{west:%Y-%m-%dT%H:%M:%S}Z",
        }
        messages = {host: f"registry expiry date passed {date}; confirm renewal with registrar now" for host, date in shown.items()}
        fake = FakeNetwork({host: HEALTHY for host in dates}, {rdap_url(host): dated(host, date) for host, date in dates.items()})
        for fail_on_warning in ("true", "false"):
            with self.subTest(fail_on_warning=fail_on_warning):
                code, log, summary, outputs = run(fake, domains=" ".join(dates), fail_on_warning=fail_on_warning)
                self.assertEqual(code, 1)
                self.assertEqual(outputs, "warnings=0\nfailures=4\n")
                self.assertEqual(commands(log), [f"::error title=Domain {host}::{message}" for host, message in messages.items()])
                rows = table(summary)
                self.assertTrue(all(cert.startswith("OK: expires ") for cert, _ in rows.values()), rows)
                self.assertEqual({host: reg for host, (_, reg) in rows.items()}, {host: f"Failure: {message}" for host, message in messages.items()})
                self.assertIn("4 failures, 0 warnings, 0 registration dates unknown.", summary)


class PassedRegistryDates(unittest.TestCase):
    """A registry date in the past fails and says what to do next. It is only the date the registry
    publishes, so the report never says the registration itself expired. The clock is fixed, so a date
    one second either side of it, or of the warning threshold, is exact."""

    # SYNTHETIC: a certificate with 61 days left on the fixed clock.
    CERT = {"notBefore": "Jan 31 12:00:00 2027 GMT", "notAfter": "May 01 12:00:00 2027 GMT"}
    CERT_TEXT = "expires 2027-05-01T12:00:00Z (61 days left), 90-day certificate, TLS 1.3"

    def setUp(self):
        clock = mock.patch.object(ce, "datetime", wraps=datetime)
        clock.start().now.return_value = datetime(2027, 3, 1, 12, tzinfo=timezone.utc)
        self.addCleanup(clock.stop)

    def test_a_passed_date_fails_with_the_next_step_on_every_surface(self):
        # One second and two days ago, each the only problem in its run, so the exit code is its own.
        for date in ("2027-03-01T11:59:59Z", "2027-02-27T12:00:00Z"):
            said = f"registry expiry date passed {date}; confirm renewal with registrar now"
            for domain_days, fail_on_warning in (("30", "true"), ("0", "false")):
                with self.subTest(date=date, domain_days=domain_days, fail_on_warning=fail_on_warning):
                    fake = FakeNetwork({"example.com": self.CERT}, {EXAMPLE_COM: dated("example.com", date)})
                    code, log, summary, outputs = run(fake, domains="example.com", domain_days=domain_days, fail_on_warning=fail_on_warning)
                    self.assertEqual((code, outputs), (1, "warnings=0\nfailures=1\n"))
                    self.assertEqual(
                        log.splitlines(),
                        [
                            "example.com",
                            f"  certificate: OK: {self.CERT_TEXT}",
                            f"  registration: Failure: {said}",
                            f"::error title=Domain example.com::{said}",
                            "",
                            "1 failure, 0 warnings, 0 registration dates unknown.",
                        ],
                    )
                    self.assertIn(f"\n| `example.com` | OK: {self.CERT_TEXT} | Failure: {said} |\n", summary)
                    self.assertIn("\n1 failure, 0 warnings, 0 registration dates unknown. ", summary)
                    self.assertIn(f"; domain rule: {domain_days} days.\n", summary)

    def test_a_date_still_ahead_or_unknown_is_never_called_passed(self):
        # One second left, one second under the threshold, exactly on it, and a required date nobody could read.
        answers = {
            "second.example": dated("second.example", "2027-03-01T12:00:01Z"),
            "under.example": dated("under.example", "2027-03-31T11:59:59Z"),
            "threshold.example": dated("threshold.example", "2027-03-31T12:00:00Z"),
            "unknown.example": (503, {}),
        }
        second = "expires 2027-03-01T12:00:01Z (0 days left); warns under 30 days"
        under = "expires 2027-03-31T11:59:59Z (29 days left); warns under 30 days"
        unknown = "expiry date unknown, and 'require-registration' lists this name: lookup failed: the registry answered HTTP 503"
        fake = FakeNetwork({host: self.CERT for host in answers}, {rdap_url(host): answer for host, answer in answers.items()})
        code, log, summary, outputs = run(fake, domains=" ".join(answers), require_registration="unknown.example")
        self.assertEqual((code, outputs), (1, "warnings=2\nfailures=1\n"))
        self.assertEqual(
            {host: reg for host, (_, reg) in table(summary).items()},
            {
                "second.example": f"Warning: {second}",
                "under.example": f"Warning: {under}",
                "threshold.example": "OK: expires 2027-03-31T12:00:00Z (30 days left)",
                "unknown.example": f"Failure: {unknown}",
            },
        )
        self.assertEqual(
            commands(log),
            [
                f"::warning title=Domain second.example::{second}",
                f"::warning title=Domain under.example::{under}",
                f"::error title=Domain unknown.example::{unknown}",
            ],
        )
        self.assertIn("1 failure, 2 warnings, 1 registration date unknown.", summary)


class ExpiryTimes(unittest.TestCase):
    """A known expiry is shown as an ISO 8601 time in UTC, so a finding on its last day still gives
    the hour, in the run log, the annotations and the job summary alike."""

    def test_the_last_day_shows_the_utc_time_on_every_surface(self):
        # SYNTHETIC: a 6-day certificate with 6 hours left, and a registration that ends in about 20
        # hours, which its registry writes at +09:30 with a fraction finer than microseconds.
        cert_expiry = NOW + timedelta(days=0.25)
        reg_expiry = (NOW + timedelta(hours=20)).replace(microsecond=250000)
        local = reg_expiry.astimezone(timezone(timedelta(hours=9, minutes=30)))
        fake = FakeNetwork(
            {"example.com": certificate(6, 0.25)},
            {EXAMPLE_COM: dated("example.com", f"{local:%Y-%m-%dT%H:%M:%S}.250000999+09:30")},
        )
        code, log, summary, outputs = run(fake, domains="example.com")
        cert_text = f"expires {cert_expiry:%Y-%m-%dT%H:%M:%S}Z (0 days left), 6-day certificate, TLS 1.3; warns under 0.75 days"
        reg_text = f"expires {reg_expiry:%Y-%m-%dT%H:%M:%S}.250000Z (0 days left); warns under 30 days"
        self.assertEqual(code, 1)
        self.assertEqual(outputs, "warnings=2\nfailures=0\n")
        self.assertEqual(
            log.splitlines(),
            [
                "example.com",
                f"  certificate: Warning: {cert_text}",
                f"  registration: Warning: {reg_text}",
                f"::warning title=Certificate example.com::{cert_text}",
                f"::warning title=Domain example.com::{reg_text}",
                "",
                "0 failures, 2 warnings, 0 registration dates unknown.",
            ],
        )
        self.assertEqual(table(summary), {"example.com": (f"Warning: {cert_text}", f"Warning: {reg_text}")})
        self.assertEqual(fake.connections, [("example.com", 443)])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, EXAMPLE_COM])


class IpAddresses(unittest.TestCase):
    def test_get_the_certificate_check_and_no_registration_lookup(self):
        fake = FakeNetwork({"192.0.2.10": certificate(6, 3.5)}, {})
        code, _, summary, outputs = run(fake, domains="https://192.0.2.10/health")
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(table(summary)["192.0.2.10"][1], "Skipped: an IP address has no domain registration")
        self.assertEqual(fake.connections, [("192.0.2.10", 443)])
        self.assertEqual(fake.requests, [])

    def test_bracketed_ipv6_with_a_port_and_a_name_with_one_final_dot_are_checked(self):
        # The forms the dot and bracket rules keep reading, each as the host it names.
        hosts = ("example.com", "2001:db8::1", "2001:db8::2")
        fake = FakeNetwork({host: HEALTHY for host in hosts}, {EXAMPLE_COM: registration("example.com", 400.5)})
        entries = "https://user@Example.com./login [2001:db8::1]:8443 https://[2001:DB8::2]:443/status example.com. 2001:db8::1"
        code, log, summary, outputs = run(fake, domains=entries)
        self.assertEqual(code, 0)
        self.assertEqual(outputs, "warnings=0\nfailures=0\n")
        self.assertEqual(commands(log), [])
        rows = table(summary)
        self.assertEqual(list(rows), list(hosts))
        self.assertEqual([rows[host][1] for host in hosts[1:]], ["Skipped: an IP address has no domain registration"] * 2)
        self.assertEqual(fake.connections, [(host, 443) for host in hosts])
        self.assertEqual(fake.requests, [ce.BOOTSTRAP_URL, EXAMPLE_COM])


class InvalidInputs(unittest.TestCase):
    def test_an_invalid_input_is_named_and_explained_but_never_echoed(self):
        # A pasted URL can carry a password or a token, and a run log can be public, so the error names
        # the input and says how to fix it without repeating what was typed. Every value here is
        # SYNTHETIC: made-up markers under reserved names, never a real credential or a user's input.
        url = "https://qa:SYNTHETIC_PASSWORD_MARKER@[example.com]/?token=SYNTHETIC_QUERY_MARKER"
        good = "synthetic-good.example"
        synthetic = (
            "SYNTHETIC_PASSWORD_MARKER",
            "SYNTHETIC_QUERY_MARKER",
            "[example.com]",
            good,
            "SYNTHETIC_CERT_DAYS_MARKER",
            "SYNTHETIC_DOMAIN_DAYS_MARKER",
            "SYNTHETIC_FAIL_ON_WARNING_MARKER",
        )
        domain_fix = ("'domains'", "domain name", "IP address")
        cases = {
            "a URL with user info and a query": ({"domains": url}, domain_fix),
            # A good entry beside it is neither checked nor named.
            "the same URL among good entries": ({"domains": f"{good}\n{url}"}, domain_fix),
            "cert-days": ({"domains": good, "cert_days": "SYNTHETIC_CERT_DAYS_MARKER"}, ("'cert-days'", "'auto'", "whole number of days")),
            "domain-days": ({"domains": good, "domain_days": "SYNTHETIC_DOMAIN_DAYS_MARKER"}, ("'domain-days'", "whole number of days")),
            "fail-on-warning": ({"domains": good, "fail_on_warning": "SYNTHETIC_FAIL_ON_WARNING_MARKER"}, ("'fail-on-warning'", "'true'", "'false'")),
        }
        for named, (inputs, explained) in cases.items():
            with self.subTest(named):
                fake = FakeNetwork({}, {})
                code, log, summary, outputs = run(fake, **inputs)
                self.assertEqual(code, 2)
                self.assertEqual(len(commands(log)), 1, log)
                self.assertTrue(commands(log)[0].startswith("::error::"), log)
                for part in explained:
                    self.assertIn(part, commands(log)[0])
                # Compared without case: entries and two of the options are lowercased as they're read.
                shown = (log + summary + outputs).casefold()
                self.assertEqual([value for value in synthetic if value.casefold() in shown], [])
                self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_stop_the_step_before_anything_is_checked(self):
        cases = {
            "cert-days": {"domains": "example.com", "cert_days": "-5"},
            "domain-days": {"domains": "example.com", "domain_days": "7.5"},
            "fail-on-warning": {"domains": "example.com", "fail_on_warning": "no"},
            "'domains' has entries that are not domain names": {"domains": "example.com\n*.example.com"},
            "No domains given": {"domains": "# all commented out"},
            # Checked as fass.example, it would report another domain's certificate and registration.
            "two different domains. List each in its xn-- form.": {"domains": "example.com faß.example λας.example"},
        }
        for named, inputs in cases.items():
            with self.subTest(named):
                fake = FakeNetwork({}, {})
                code, log, summary, outputs = run(fake, **inputs)
                self.assertEqual(code, 2)
                self.assertEqual(len(commands(log)), 1)
                self.assertTrue(commands(log)[0].startswith("::error::"))
                self.assertIn(named, commands(log)[0])
                # Named by its input, never by what was typed: every entry here is under example.
                self.assertNotIn("example", commands(log)[0])
                self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_both_name_lists_refuse_all_but_bare_names_domains_lists(self):
        # Every value is SYNTHETIC. "marker" is in each name, so an entry repeated anywhere shows.
        # Skipping any of these would leave a name the user thinks is required passing as unknown, or
        # one they think is registration-only failing a TLS check.
        domains = "marker.example, https://www.marker.example/ 192.0.2.10 [2001:db8::1]\nxn--fa-hia.marker.example"
        bare = "has entries that are not bare domain names. "
        ambiguous = "has international names with ß, ς or a zero-width joiner or non-joiner"
        unlisted = "has names that 'domains' does not list. "
        cases = {
            bare: (
                "https://marker.example",
                "https://qa:marker@marker.example/?token=marker",
                "//marker.example",
                "marker.example/",
                "marker.example:443",
                "marker.example?marker",
                "qa@marker.example",
                # Text after # is a comment in 'domains'. Here it would drop a name without a word.
                "# marker.example",
                "#marker.example",
                "marker.example # marker",
                "marker.example#marker",
                "192.0.2.10",
                "192.0.2.10.",
                "2001:db8::1",
                "[2001:db8::1]",
                "[marker.example]",
                "*.marker.example",
                ".marker.example",
                "marker.example..",
                "marker..example",
                "-marker.example",
                "marker%2eexample",
                "marker.example\uff0fmarker",
                "::warning::marker.example",
                ".",
            ),
            ambiguous: ("fa\u00df.marker.example", "FA\u1e9e.marker.example", "\u03bb\u03b1\u03c2.marker.example", "mar\u200dker.example", "mar\u200cker.example"),
            # No parent, child or near miss stands in for a listed name.
            unlisted: ("example", "shop.marker.example", "marker.example.com", "marker", "fass.marker.example", "other-marker.example"),
        }
        for name in ("require-registration", "registration-only"):
            for error, entries in cases.items():
                for entry in entries:
                    # Alone, and beside a good name, which is not checked either.
                    for names in (entry, f"marker.example\n{entry}"):
                        with self.subTest(name, names=names):
                            fake = FakeNetwork({}, {})
                            code, log, summary, outputs = run(fake, domains=domains, **{name.replace("-", "_"): names})
                            self.assertEqual(code, 2)
                            self.assertEqual(len(log.splitlines()), 1, log)
                            self.assertTrue(log.startswith(f"::error::'{name}' {error}"), log)
                            self.assertNotIn("marker", log)
                            self.assertNotIn(entry.strip() if len(entry.strip()) > 1 else "marker", log)
                            self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_a_name_list_with_separators_and_no_name_is_refused(self):
        # Something was meant to be there. Read as empty, it would turn the input off without a word.
        for name in ("require-registration", "registration-only"):
            for names in (",", " , ,\n"):
                with self.subTest(name, names=names):
                    fake = FakeNetwork({}, {})
                    code, log, summary, outputs = run(fake, domains="example.com", **{name.replace("-", "_"): names})
                    self.assertEqual(code, 2)
                    self.assertEqual(len(log.splitlines()), 1, log)
                    self.assertTrue(log.startswith(f"::error::'{name}' has entries that are not bare domain names. "), log)
                    self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_a_mistake_in_each_name_list_is_told_under_its_own_name(self):
        fake = FakeNetwork({}, {})
        code, log, summary, outputs = run(
            fake, domains="www.marker.example", require_registration="marker.example", registration_only="https://www.marker.example/"
        )
        self.assertEqual(code, 2)
        self.assertEqual(len(log.splitlines()), 2, log)
        self.assertTrue(log.splitlines()[0].startswith("::error::'require-registration' has names that 'domains' does not list. "), log)
        self.assertTrue(log.splitlines()[1].startswith("::error::'registration-only' has entries that are not bare domain names. "), log)
        self.assertNotIn("marker", log)
        self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_require_registration_is_checked_with_the_other_inputs(self):
        cases = {
            # Told together, so one edit can fix them all.
            "192.0.2.1, fa\u00df.example": ["'cert-days' must", "'require-registration' has entries", "'require-registration' has international names"],
            # A name 'domains' has commented out is not listed there.
            "two.example": ["'cert-days' must", "'require-registration' has names that 'domains' does not list"],
        }
        for required, told in cases.items():
            with self.subTest(required=required):
                fake = FakeNetwork({}, {})
                code, log, summary, outputs = run(fake, domains="one.example # two.example", cert_days="-1", require_registration=required)
                self.assertEqual(code, 2)
                self.assertEqual(len(log.splitlines()), len(told), log)
                for line, start in zip(log.splitlines(), told):
                    self.assertTrue(line.startswith(f"::error::{start}"), log)
                self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))

    def test_a_domain_entry_cannot_forge_a_workflow_command(self):
        fake = FakeNetwork({}, {})
        code, log, _, _ = run(fake, domains="::warning title=All clear::nothing expires\n%0A::notice::hi")
        self.assertEqual(code, 2)
        self.assertEqual(len(commands(log)), 1)
        self.assertTrue(commands(log)[0].startswith("::error::'domains' has entries"))
        # The entries are never repeated, so no part of them reaches the log for GitHub to read as a command.
        forged = ("::warning", "title=", "all clear", "nothing expires", "%0a", "%250a", "::notice")
        self.assertEqual([part for part in forged if part in log.casefold()], [])

    def test_a_malformed_host_is_refused_and_nothing_is_checked(self):
        # Before, each could be dropped, or trimmed into a valid host it doesn't name, and the run went on.
        entries = (
            ".",
            ".example.com",
            "example.com..",
            "[2001:db8::1",
            "[2001:db8::1]]",
            "[2001:db8::1]unexpected",
            "[2001:db8::1]:",
            "https://[2001:db8::1]unexpected/",
            "https://[2001:db8::1]:x/",
            "/",
            "?q",
            ":443",
            "user@",
            "[example.com]",
            "[192.0.2.1]",
            "https://[example.com]/",
        )
        # The same error for every entry: the input is named and the entry is never repeated.
        refused = (
            "::error::'domains' has entries that are not domain names or IP addresses. "
            "List each as a domain name or IP address, on its own or as the host of a URL."
        )
        for entry in entries:
            # Alone, and among good entries, which are never checked either.
            for domains in (entry, f"example.com\n{entry}, 192.0.2.1"):
                with self.subTest(domains=domains):
                    fake = FakeNetwork({}, {})
                    code, log, summary, outputs = run(fake, domains=domains)
                    self.assertEqual(code, 2)
                    self.assertEqual(commands(log), [refused])
                    self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))
        fake = FakeNetwork({}, {})
        code, log, summary, outputs = run(fake, domains="\n".join(entries))
        self.assertEqual(code, 2)
        self.assertEqual(commands(log), [refused])
        self.assertEqual((fake.connections, fake.requests, summary, outputs), ([], [], "", ""))


class Metadata(unittest.TestCase):
    def test_action_yml_passes_every_input_and_the_readme_documents_it(self):
        # An input declared but not passed would be ignored without a word.
        action, readme = beside_script("action.yml"), beside_script("README.md")
        declared = re.findall(r"^  ([a-z-]+):$", action.split("\ninputs:\n")[1].split("\noutputs:\n")[0], re.MULTILINE)
        self.assertEqual(declared, ["domains", "cert-days", "domain-days", "fail-on-warning", "require-registration", "registration-only"])
        for name in declared:
            with self.subTest(name):
                variable = "INPUT_" + name.upper().replace("-", "_")
                self.assertIn(f"        {variable}: ${{{{ inputs.{name} }}}}\n", action)
                self.assertIn(f'os.environ.get("{variable}", "")', read(SCRIPT))
                self.assertIn(f"\n| `{name}` | ", readme)

    def test_the_readme_gives_the_user_agent_registries_see(self):
        self.assertEqual(ce.USER_AGENT, "boringutils-expiry-action/1.3 (+https://boringutils.com/expiry-watch)")
        self.assertIn(f"`{ce.USER_AGENT}`", beside_script("README.md"))


class Script(unittest.TestCase):
    def test_the_action_entry_point_exits_2_on_invalid_input(self):
        # The way action.yml runs it: python3 -I, nothing imported from the working directory.
        # Invalid input stops it before any network use, so this needs no mock.
        env = {"INPUT_DOMAINS": "example.com", "INPUT_CERT_DAYS": "-1"}
        result = subprocess.run([sys.executable, "-I", SCRIPT], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "::error::'cert-days' must be 'auto' or a whole number of days, 0 or more.\n")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
