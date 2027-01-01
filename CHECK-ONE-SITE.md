# Check one site’s certificate and domain expiry from your terminal

**Run one command to see when a site’s certificate and domain registration expire,** with no workflow or account. You need Linux, Bash, curl and Python 3.

This is the v1.3.1 script from [our GitHub Action](README.md), made by [Boring Utils](https://boringutils.com). Check only public sites you run or have permission to check.

## 1. Download the script and read it

```bash
mkdir check-one-site && cd check-one-site &&
  curl -q --proto '=https' -fsSo check_expiry.py \
    'https://raw.githubusercontent.com/hal-boring-utils/check-expiry-action/f8d02a576f4a77421c85740df767afba96220c49/check_expiry.py' &&
  test -s check_expiry.py && echo 'Downloaded check_expiry.py'
```

If you don’t see “Downloaded check_expiry.py”, stop here. To try again, change to a new, empty directory first. If you do see it, read the file before you run it, with `less check_expiry.py` or [on GitHub at the same commit](https://github.com/hal-boring-utils/check-expiry-action/blob/f8d02a576f4a77421c85740df767afba96220c49/check_expiry.py).

## 2. Run one command

Change the name on the first line to your registered domain, without `www` or `https://`.

**A. `example.com` and `www.example.com` both serve HTTPS**, even if one only redirects to the other:

```bash
site='example.com'
env -i PATH="$PATH" \
  INPUT_DOMAINS="$site www.$site" \
  INPUT_REQUIRE_REGISTRATION="$site" \
  python3 -I check_expiry.py
echo "Exit code: $?"
```

If the site has no `www` by design, also change the third line of A to `INPUT_DOMAINS="$site" \`, with nothing after the backslash.

**B. Only `www.example.com` serves HTTPS**, and `example.com` isn’t meant to, not even to redirect:

```bash
site='example.com'
env -i PATH="$PATH" \
  INPUT_DOMAINS="$site www.$site" \
  INPUT_REGISTRATION_ONLY="$site" \
  python3 -I check_expiry.py
echo "Exit code: $?"
```

Both need a readable registration date for `example.com`. B shows that name’s certificate as “Skipped”, so a bad one there goes unreported.

Both passed for boringutils.com on January 1, 2027, with Python 3.14.7. That domain does serve HTTPS, so B’s run only demonstrated the skip.

`env -i` drops inherited variables, including the script’s other inputs, GitHub’s output files and proxy settings. `PATH` and your computer’s network, DNS and trusted certificates still apply.

## 3. Read the result

Look for the line of counts, such as `0 failures, 0 warnings, …`, then the exit code:

- **0 with counts:** no failures, and no warnings by this script’s rules.
- **1 with counts:** at least one warning or failure.
- **2:** nothing was checked. An `::error` line says which input the script rejected. Without one, Python probably couldn’t open the file, so check the folder.
- **0 or 1 without counts, or any other code:** not evidence about the site.

Read the printed code. After `echo`, `$?` is no longer the check’s, so don’t use these snippets for automation.

What the lines mean (with code 0 or 1, `::error` and `::warning` lines only repeat a finding in GitHub’s format):

- **Certificate `OK`:** this computer trusted it for that name, on this connection.
- **`Warning`:** a certificate has under an eighth of its lifetime left (under 30 days if it lasts over 100), or a registration has under 30 days. Check the renewal with the host or registrar.
- **`not trusted`:** verification failed on this connection. Send the host the reason, and [test the other addresses](TROUBLESHOOTING.md#3-test-one-address-at-a-time).
- **`could not check`:** DNS, the connection or TLS failed, which doesn’t mean expired. Check the name and your network, then ask the host.
- **`registry expiry date passed`:** [not proof of a lapse](README.md#when-the-registrys-date-has-passed). Confirm the renewal with the registrar now.
- **`expiry date unknown`:** not proof either way. Check the spelling, then get the date from the registrar. Some registries publish no date the script can read, or have no lookup it supports. While that’s so, neither command can pass, but the certificate lines still count. After `HTTP 429`, wait before you try again.
- **`Unknown: not found in the registry` for `www`:** normal, because `www` usually has no registration of its own. Any other reason isn’t proof either way: the lookup may have failed.

**Passed, but someone sees a certificate warning?** [Compare the site’s addresses](TROUBLESHOOTING.md).

**Want this on a schedule?** Use the [GitHub Action](README.md#usage) with the setting for [A](README.md#optional-fail-when-a-registration-date-is-unknown) or [B](README.md#when-only-www-serves-https).

## Limits and privacy

For each certificate, the script may try several addresses, but it checks TLS only on the first that accepts a connection. Others can serve a different certificate.

To check certificates, A connects on port 443 only to the names listed, and B only to `www`. Both also fetch the list of registries from `data.iana.org`. Where a lookup is available, they ask the registry about each exact name listed, following any redirects. The sites, IANA and the registry can see your source IP address, and your DNS resolver sees the hosts looked up.

## Did it help?

You can say so in the [repository’s issues](https://github.com/hal-boring-utils/check-expiry-action/issues). They’re public, so leave out domains, client names and output. A prompt, if you want one: “I ran A or B locally, not the Action, on a site I look after. It helped me…, or I got stuck at…”
