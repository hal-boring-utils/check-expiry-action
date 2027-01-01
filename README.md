# Check certificate and domain expiry

A GitHub Action for a scheduled workflow. By default, it checks the TLS certificate and the domain registration of each domain you list, and fails the run when a certificate has expired, when the registry’s expiry date for a domain has passed, when either date is close, or when a certificate can’t be verified or reached. Every result goes to the run log and the job summary.

It runs on your runner and needs no account, API key or token. It’s one Python 3 script that uses only the standard library: GitHub fetches the action like any other, but no extra packages are installed and no dependency code is downloaded at runtime. Besides your hosts’ certificates, the only data it fetches is the RDAP data described below, and it sends nothing to us: no telemetry. GitHub’s Ubuntu and macOS runners already have `python3`; Windows runners are untested.

Made by Boring Utils ([boringutils.com](https://boringutils.com)), the studio behind the hosted [Expiry Watch](https://boringutils.com/expiry-watch). This action doesn’t use Expiry Watch or any Boring Utils server. Only the optional [check-in templates](#optional-notice-when-scheduled-runs-stop) call us, from a separate job you add yourself.

**Setting up one client’s website?** Copy a ready-made workflow instead of combining the snippets below: [choose one of three](#choose-one-template), by whether the bare domain serves HTTPS and whether its registration date must be known. Each runs this check every day and helps you notice when scheduled runs stop.

## Usage

```yaml
# .github/workflows/expiry.yml
name: Expiry check

on:
  schedule:
    - cron: '17 6 * * *' # every day at 06:17 UTC
  workflow_dispatch:

permissions: {}

jobs:
  expiry:
    runs-on: ubuntu-latest
    steps:
      - uses: hal-boring-utils/check-expiry-action@v1
        with:
          domains: |
            example.com
            www.example.com
```

`example.com` and `www.example.com` are example hosts: replace them with your own HTTPS hosts.

List each registered domain itself, not only its subdomains: a registration is looked up under exactly the name you list (see [What it checks](#what-it-checks)).

By default, every name you list also gets the TLS certificate check on port 443, so a registered domain that doesn’t serve HTTPS fails as “could not check”. For one that isn’t meant to, see [When only www serves HTTPS](#when-only-www-serves-https).

`v1` is a release branch that only moves forward, to each 1.x release; its history is never rewritten. Each release also gets a version tag that never moves, starting with `v1.0.0`. To review every change before it runs, pin a version tag or a full commit SHA instead.

## When only www serves HTTPS

Say a client’s site is at `www.example.com`, and `example.com` is registered but doesn’t answer on port 443. List both names, and name `example.com` in `registration-only`, available from `v1.3.0`. In the [workflow above](#usage), the step becomes:

```yaml
      - uses: hal-boring-utils/check-expiry-action@v1.3.1
        with:
          domains: |
            www.example.com
            example.com
          registration-only: example.com
```

The action still checks the certificate of `www.example.com` and looks up both registrations, and any of these can fail the run. The registration of `www.example.com` usually shows as “Unknown”, which alone doesn’t. The action makes no TLS connection to `example.com`, and the run log and the job summary show that certificate as “Skipped”.

- **Skipping TLS hides its faults.** By default, the action checks TLS for every name in `domains`; `registration-only` turns that off for the names in it. If a skipped certificate has expired or doesn’t match the name, the action won’t tell you. So keep `www`, and any other name that serves HTTPS or should, in `domains` but not in `registration-only`. That includes a bare domain that only redirects to `www`: over HTTPS, a browser checks its certificate before it follows the redirect.
- **An unknown registration date for a name in `registration-only` fails the run**, whatever `fail-on-warning` says, because it’s all the action checks for that name. You don’t need to name it in [`require-registration`](#optional-fail-when-a-registration-date-is-unknown) too. If a registered domain shows as “not found in the registry”, check with its registrar before you drop it from the list: the registration may be gone. If the registry has the domain but publishes no date the action can read, take the name out of `domains` and `registration-only`, and watch its expiry with its registrar.

**Optional: with the [check-in template](#optional-notice-when-scheduled-runs-stop).** Copy [`scheduled-check-in-www-only.yml`](https://github.com/hal-boring-utils/check-expiry-action/blob/main/examples/scheduled-check-in-www-only.yml), which already has the step above, and put your own names in both `domains` and `registration-only`. It checks in only after the whole `expiry` job passes, so a bad certificate on `www.example.com` or an unknown date for `example.com` means no check-in.

## How you hear about a failure

A failed run is the only alert this action gives, and it can’t promise that alert reaches you:

- GitHub notifies one person about a scheduled workflow. At first that’s whoever created it. When someone edits its cron line, notifications switch to that person, and when someone re-enables it after it was turned off, they switch to whoever re-enabled it. That person hears about it only if their notification settings include Actions ([GitHub’s docs on notifications](https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs)).
- GitHub can delay scheduled runs when Actions is busy, and may drop some at times of high load. They run only from the default branch.
- In a public repository, GitHub turns scheduled workflows off after 60 days without repository activity.

See [GitHub’s docs on scheduled events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). A quiet inbox doesn’t mean a run passed: look at the workflow’s runs now and then.

## Optional: fail when a registration date is unknown

Sometimes the action can’t tell when a registration expires, for example because the registry is down or its answer has no date the action can read. By default that shows as “Unknown”, and an unknown date alone doesn’t fail the run. To make it fail for a client’s domain, name that domain in `require-registration`, available from `v1.2.0`. In the [workflow above](#usage), the step becomes:

```yaml
      - uses: hal-boring-utils/check-expiry-action@v1.3.1
        with:
          domains: |
            example.com
            www.example.com
          require-registration: example.com
```

If the expiry date of `example.com` is unknown, the run then fails, even with `fail-on-warning: false`. The failure gives the reason and never says the domain expired. `www.example.com` isn’t named in `require-registration`, so an unknown date there still doesn’t fail the run on its own.

- **Name registered domains, not their subdomains.** `www.example.com` usually has no registration record of its own, and requiring a name without one fails every run.
- **First check that there is a date to read.** A registry may not publish one. Run the check without `require-registration`: if the domain’s registration says “no expiry published by the registry” or “registration lookup unavailable for this ending”, requiring it would fail every run for as long as that lasts.
- **When it fails, look up the expiry date with the domain’s registrar.** A registry outage or rate limit fails the run too, and the action asks about each name only once per run. If the reason says `HTTP 429`, the registry is limiting requests. Don’t re-run right away: wait until the limit has passed, or leave it to the next scheduled run.

### Use it with the check-in template

Copy [`scheduled-check-in-require-registration.yml`](https://github.com/hal-boring-utils/check-expiry-action/blob/main/examples/scheduled-check-in-require-registration.yml), which already names `example.com` in `require-registration`, and put your own registered domain there and in `domains`.

**Before you start, check that HTTPS works on the bare domain.** The exact bare registered domain (the apex, such as `example.com`) must be in `domains` as well as in `require-registration`, and this template checks TLS on port 443 for every entry in `domains`. If the apex fails that check, the `expiry` job fails and the run doesn’t check in, even when RDAP returns a readable expiry date.

If only `www` is meant to serve HTTPS, follow [When only www serves HTTPS](#when-only-www-serves-https) instead.

An unknown registration date for that domain fails the `expiry` job, and that run doesn’t check in. Re-running it, or starting a run by hand, can’t check in either, even if it passes: only a later scheduled run that passes on its first attempt can.

## Optional: notice when scheduled runs stop

A scheduled run that never starts leaves no failed run to notice. Each template below adds a second job to the daily check: after a scheduled check passes, it calls a private link at [Boring Utils job check-ins](https://boringutils.com/job-check-ins), and we email you if the next call is late. The action itself still needs no account and sends us nothing. Check-ins are a separate hosted service: one job is free, with a confirmed email address, and the call carries no domain, repository name or result.

Use it in the repository a client’s site is deployed from, and list only that site’s hosts: [GitHub’s terms](https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features#actions) keep its hosted runners for the repository’s own project. Before you turn it on in a private repository, check your [Actions time allowance](https://docs.github.com/en/billing/concepts/product-billing/github-actions): the second job uses runner time too.

### Choose one template

| Your site | Copy this one | If the date for `example.com` is unknown |
| --- | --- | --- |
| `example.com` and `www.example.com` both serve HTTPS, and the registration date must be known | [`scheduled-check-in-require-registration.yml`](https://github.com/hal-boring-utils/check-expiry-action/blob/main/examples/scheduled-check-in-require-registration.yml) | The run fails and doesn’t check in |
| Only `www.example.com` serves HTTPS: `example.com` is registered but doesn’t answer on port 443, not even to redirect | [`scheduled-check-in-www-only.yml`](https://github.com/hal-boring-utils/check-expiry-action/blob/main/examples/scheduled-check-in-www-only.yml) | The run fails and doesn’t check in |
| Both serve HTTPS, and an unknown date is acceptable, for example because the registry publishes none | [`scheduled-check-in.yml`](https://github.com/hal-boring-utils/check-expiry-action/blob/main/examples/scheduled-check-in.yml) (the default) | The log says “Unknown”, and the run can still pass and check in |

- **Use only one for each site.** Two would share a link, so one could go on checking in and hide that the other had stopped.
- **If `https://example.com` redirects to `www`, it serves HTTPS,** so don’t use the www-only template: it [never checks the bare domain’s certificate](#when-only-www-serves-https).
- **Unknown doesn’t mean expired, or fine.** The action couldn’t read a date, and the log says why: [look it up with the registrar](#optional-fail-when-a-registration-date-is-unknown). A registry expiry date that has passed fails the run in all three. The log says “registry expiry date passed” and gives the date. That doesn’t prove a lapse: [confirm the renewal with the registrar](#when-the-registrys-date-has-passed).

All three pin the action to the full commit SHA of v1.3.1, so there’s no version to edit. Older pinned copies don’t update themselves: to get the corrected wording in an existing v1.3.0 template, copy only the `uses:` line from its matching new template and keep your custom settings.

### Set it up

Replacing the whole template? Keep your job and secret. Note your hosts, other inputs and schedule, then start at step 3 and restore those settings in the new copy.

1. [Add a job](https://boringutils.com/job-check-ins) that runs every 1 day with, say, 6 hours’ grace. Its name appears in the emails, so keep private client details out of it.
2. Save its link, shown once, as a [repository Actions secret](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets) named `BORING_UTILS_EXPIRY_PING`. Use the link for this workflow only, and keep it out of files, logs and issues: anyone who has it can check in. Skip the backup steps shown beside it.
3. Copy your template to `.github/workflows/expiry.yml` on the default branch, in place of the basic workflow or your older copy. Replace every example host, in `domains` and, in the two stricter templates, in `require-registration` or `registration-only` too. That input takes your bare registered domain, written as it is in `domains`: a name `domains` doesn’t list fails the run before anything is checked. Leave no example host in `domains`: it would be checked too, and could pass.
4. Check what it covers, without sending a check-in: in Actions, choose “Expiry check with check-in”, then “Run workflow”. A run started by hand skips `check_in`. In the run’s summary, look for your own hosts and no others. Each certificate should say “OK”, except the bare domain’s in the www-only template, which says “Skipped”. The bare domain’s registration should show an expiry date: only the default template passes without one. For `www`, an “Unknown” registration is normal.
5. After the next scheduled run, look for “On time” beside the job on [your jobs page](https://boringutils.com/manage). A run that passed isn’t proof of a check-in: one we didn’t confirm only shows a warning. Until we count a first check-in, nothing can be late and no email goes out.
6. Still “Waiting for its first ping”? In Actions, look for the scheduled run’s first attempt. If it was re-run, open the run and choose the first attempt from the “Latest” menu. Manual runs and re-runs skip `check_in` and can’t start monitoring.
   - **No scheduled run?** Allow time after the scheduled start (06:17 UTC in the templates). GitHub can [delay or drop runs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). If there’s still no run, check that the workflow is enabled and its file, including `schedule`, is on the default branch. Worked before, then stopped? See [GitHub’s account troubleshooting](https://docs.github.com/en/actions/how-tos/troubleshoot-workflows#scheduled-workflow-stopped-running).
   - **`expiry` failed?** No check-in was sent. Check its log, fix the cause and wait for the next scheduled run.
   - **`expiry` passed?** Read any `check_in` warning, then check [your jobs page](https://boringutils.com/manage): an unconfirmed check-in may have counted. If it still says “Waiting for its first ping” after a timeout, wait for the next scheduled run. If the warning says “No check-in was sent”, check the secret’s name and make sure you copied just the job’s link.

What to expect:

- **Late** is counted from the last check-in, not from a time of day: about 30 hours with the settings above, which leaves room for [GitHub’s delays](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). The run may be delayed or dropped, the check may have failed (warnings fail it by default, and so does an unknown date in the two stricter templates), or the call may not have reached us, so look at the runs in Actions.
- **A run that passes doesn’t clear it by itself:** a later check-in that we count does. Runs started by hand and re-runs don’t check in: the template needs a `schedule` event and a [`github.run_attempt`](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts) of 1.
- **On time** doesn’t mean everything was checked. An unknown registration date alone doesn’t fail the default template’s check, so [use the one that requires it](#use-it-with-the-check-in-template) if it should. A name in [`registration-only`](#when-only-www-serves-https) does need a known date, but its certificate is skipped.
- **A check-in the workflow can’t confirm** shows a warning, and the run still passes. We may have counted it anyway.
- **Our emails** can be late or go missing too, so look at the runs now and then.

## What it checks

For each domain:

- **Certificate.** By default, the action connects to port 443, sends the host name (SNI) and verifies the chain and the host name with Python’s `ssl.create_default_context()` and the runner’s trust store. Then it reads the certificate’s start and expiry dates. If verification fails, that’s a failure, with the reason: an expired certificate, a hostname mismatch, a self-signed certificate, or a chain it can’t complete (`unable to get local issuer certificate`). If it can’t connect at all, that’s a failure too, reported as “could not check” and never as “expired”. A name in [`registration-only`](#when-only-www-serves-https) gets no certificate check and shows as “Skipped”.
- **Domain registration.** It asks the registry for the name’s TLD, found in IANA’s bootstrap file (`https://data.iana.org/rdap/dns.json`), about exactly the name you list, over RDAP, and reads the expiry date: the event whose `eventAction` is `expiration`. It uses an answer only when it is the registry’s domain record of that same name: its `objectClassName` is `domain`, and each name it gives (`ldhName`, `unicodeName`) is the name you listed. A subdomain such as `www.example.com` usually has no record of its own, so its registration shows as “Unknown” with a note to list its registered domain too: list `example.com` as well, and the `example.com` row shows its date, if the registry gives one the action can read. When the registry is down, doesn’t know the name, answers about a different name, or answers without an expiry date or with one the action can’t read as a full RFC 3339 date and time with its UTC offset (RDAP’s date format, [RFC 9083, section 3](https://www.rfc-editor.org/rfc/rfc9083#section-3)), or when IANA’s bootstrap file gives no RDAP lookup for the name’s ending, the registration shows as “Unknown” with the reason, and that alone doesn’t fail the run unless [`require-registration`](#optional-fail-when-a-registration-date-is-unknown) or [`registration-only`](#when-only-www-serves-https) lists the name. Each name is looked up and counted once, however you write it: as a URL, in capitals, with a final dot, or an international name in Unicode or in its `xn--` form.
- **IP addresses** get the certificate check only.

Results go to the run log and to the job summary, a table with a row for each host and a count of failures, warnings and unknown registration dates. Failures and warnings also appear as annotations; GitHub shows only a limited number of annotations per step, so the log and the summary are the full record. Each expiry is shown as an ISO 8601 time in UTC, such as `2027-08-13T04:00:00Z`, with any fraction of a second a registry gives, to the microsecond.

**Not a browser.** Browsers use their own root stores and rules: some fetch an intermediate certificate the server didn’t send, and they check things this action doesn’t, such as revocation and Certificate Transparency. A browser and this check can disagree, in either direction.

### When the registry’s date has passed

The check fails, whatever `domain-days` and `fail-on-warning` say. From v1.3.1 the message gives the date and the next step. With a made-up date: “registry expiry date passed 2026-12-01T12:00:00Z; confirm renewal with registrar now”. v1.3.0 and earlier say “expired” instead, for the same date.

**That isn’t proof the registration lapsed.** The action reads the registry’s `expiration` event, and the registrar’s own expiration date can differ ([ICANN’s notice to registrars, September 30, 2025](https://itp.cdn.icann.org/en/files/contracted-parties-communications/registrar-registration-expiration-date-30-09-2025-en.pdf)). A date still ahead isn’t proof of a renewal either: the action doesn’t verify payment or renewal. Check both with the registrar.

## Where it connects

Everything runs on the runner, which connects to:

- each host you list, except names in `registration-only`, on port 443: a TLS handshake, and no page is requested
- `data.iana.org`, once per run, for the bootstrap file (data that lists each TLD’s RDAP server)
- each registry’s RDAP server, once per domain name you list, and any address it redirects to

Requests to IANA and the registries name the action in their user agent, `boringutils-expiry-action/1.3 (+https://boringutils.com/expiry-watch)`, so their operators can see what is asking. Each name is looked up as itself, so the registries see every domain name you list, subdomains included.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `domains` | (required) | Domains or IP addresses, separated by newlines, commas or spaces. URLs work too; only the host name is used, and the check always uses port 443. Text after `#` is ignored. A registration is looked up under exactly the name listed, so list a subdomain’s registered domain too to check that registration. By default, every name listed also gets the TLS certificate check; names in `registration-only` don’t. |
| `cert-days` | `auto` | When a certificate warns. `auto` uses the lifetime rule below. A whole number warns when fewer than that many days are left; `0` never warns. An expired certificate always fails. |
| `domain-days` | `30` | Warn when a registration expires in fewer than this many days. A whole number; `0` never warns. A [registry expiry date that has passed](#when-the-registrys-date-has-passed) always fails. |
| `fail-on-warning` | `true` | `true` or `false`. With `false`, warnings are reported without failing the step. Failures always fail it. |
| `require-registration` | (none) | Names whose registration must have a known expiry date, separated by newlines, commas or spaces. For these names, an unknown date is a failure, whatever `fail-on-warning` says. Each must be a bare name that `domains` lists too, such as `example.com`. Capitals, one final dot, repeats, and an international name in Unicode or in its `xn--` form are fine. |
| `registration-only` | (none) | Names that serve no HTTPS, written by the same rules as `require-registration`. The action makes no TLS connection to them and shows their certificate as “Skipped”, so [leave out any name that serves HTTPS](#when-only-www-serves-https), even only to redirect. An unknown registration date is a failure for these names too. A name can be in both inputs, and counts once. |

Everything from the first `#` on a line to the end of that line is read as a comment, even when the `#` is inside a URL. So the line `https://app.example.com/#/login, https://api.example.com/` checks `app.example.com` and skips `api.example.com`, because that host comes after the `#`. To keep later hosts from being dropped, put each URL on its own line, or remove the `#` and everything after it from each URL before you list it.

An input the action can’t read, such as `cert-days: -5`, an entry in `domains` that isn’t a domain name or IP address, an international name it could read as two different domains (see [Limits](#limits)), or `fail-on-warning: no`, fails the step with an error that names the input and says what it accepts, before anything is checked. This covers a lone `.`, a leading dot, more than one final dot (one final dot is fine), and brackets left unclosed, followed by anything but a numeric port, or around anything but an IPv6 address, such as `.example.com` or `[2001:db8::1]unexpected`: they’re refused, never trimmed into a host you didn’t list.

`require-registration` and `registration-only` are stricter, so that a typo can’t quietly leave a name out. A URL, a port, an IP address, a `#` comment or a name that `domains` doesn’t list fails the step the same way. The name itself must be listed: `www.example.com` in `domains` doesn’t cover `example.com`.

The error doesn’t repeat what you typed, so with a long list, check each entry against the rules above. That isn’t a way to keep a value private: GitHub may show a step’s inputs in the run log itself. List host names in `domains`, never a URL with a user name, password or token in it.

## Outputs

| Output | Meaning |
| --- | --- |
| `warnings` | Number of warnings. |
| `failures` | Number of failures: an expired, untrusted or unreachable certificate, a registry expiry date that has passed, or an unknown date for a name in `require-registration` or `registration-only`. |

Each host counts once for its certificate and once for its registration; a skipped certificate counts as neither a warning nor a failure. The run log and the job summary also count unknown registration dates. An unknown date for a name in `require-registration` or `registration-only` counts there and as a failure.

## The lifetime rule (`cert-days: auto`)

- **Certificates of 100 days or less** warn once **less than an eighth of their lifetime** is left: 8 days for a 64-day certificate, about 11 for a 90-day one, under 6 for a 45-day one.
- **Longer certificates** warn at **30 days**.

Why the rule follows lifetime: certificates are getting shorter. Let’s Encrypt’s default profile moves from 90-day to 64-day certificates on February 10, 2027, and to 45 days in 2028 ([Let’s Encrypt, October 7, 2026](https://letsencrypt.org/2026/10/07/64-day-certs/)). Automated renewal (certbot, Caddy, most hosts and CDNs) normally replaces a short-lived certificate when about a third of its lifetime is left: about 15 days before a 45-day certificate expires. A fixed 30-day warning would go off for about two weeks of every healthy 45-day certificate’s life, before its renewal is even due. By the time only an eighth is left, renewal is well past due: a 45-day certificate warns once fewer than 5.625 days remain. The time until your next scheduled run comes out of that notice, so how much is left when you see the warning depends on your schedule.

Certificates valid for only a few days have hours left by this rule, so a daily run can go straight from OK to expired. For those, schedule the workflow more often than once a day.

## Limits

- **Exact names only, on purpose.** Earlier releases guessed a host’s registered domain from its last two or three labels, and the guess could be someone else’s registration: `shop.example.co.at` was looked up as `co.at`, and any date the registry gave for `co.at` was reported on that row. The action now looks up exactly the name you list and uses only the registry’s record of that name, so it doesn’t report another registration’s date as yours. In exchange, a subdomain’s own registration usually shows as “Unknown”, so list its registered domain too, and the registries see each name you list.
- **International names with ß, ς, or a zero-width joiner or non-joiner** go in their `xn--` form. IDNA 2008 encodes `faß.de` as `xn--fa-hia.de`, while the older IDNA 2003, which [Python’s built-in codec](https://docs.python.org/3/library/codecs.html#module-encodings.idna) follows, makes it `fass.de`: two different domains. Rather than check the wrong one, the action stops with an error that asks for the `xn--` form.
- **One address.** The certificate check connects to whichever address the runner resolves. Behind a CDN or load balancer, other edges or nodes can serve a different certificate.
- **Expired certificates.** When verification fails, the action reports the reason but not the dates, because Python only reads the dates of a certificate it verified.
- **Port 443 only**, and the runner’s network: a host that is private or firewalled from GitHub’s runners shows as “could not check”.
- It informs; it doesn’t guarantee. A passing run means nothing that fails it turned up at that moment. Its log can still show unknown dates, skipped certificates and, with `fail-on-warning: false`, warnings.

## Email alerts without CI

If you’d rather get an email than a failed run, our hosted [Expiry Watch](https://boringutils.com/expiry-watch) checks certificates and registration expiry dates once a day and emails you alerts, free for up to 10 domains. It’s a separate service: it times its alerts by its own rules, doesn’t read this action’s settings and has no `registration-only` option.

## Development

```sh
python3 -m unittest -v                                  # unit and end-to-end tests; the network is mocked
INPUT_DOMAINS="example.com" python3 -I check_expiry.py  # a real check from your machine
```

`examples/verify.yml` is a workflow template, and this repository doesn’t run it: GitHub runs only the workflows in `.github/workflows/`. To use it, copy it to `.github/workflows/verify.yml` in a GitHub repository that holds this action’s code, such as a fork, and start it by hand (Actions, Verify, Run workflow) once a release is published. It runs the unit tests and two checks of what is published: the job the [expiry guide](https://boringutils.com/guides/check-ssl-certificate-expiry) gives readers to copy, as written, with `@v1`, and a job that installs the version tag you name from this repository on Ubuntu and macOS runners, checks real hosts and makes sure an unreachable one fails.

## License

MIT. See [LICENSE](https://github.com/hal-boring-utils/check-expiry-action/blob/main/LICENSE). Made by Boring Utils.
