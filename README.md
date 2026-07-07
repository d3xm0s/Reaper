# REAPER

[![ci](https://github.com/d3xm0s/Reaper/actions/workflows/ci.yml/badge.svg)](https://github.com/d3xm0s/Reaper/actions/workflows/ci.yml)

Automated web vulnerability scanner.

Point it at a URL. It crawls the target, pulls every query parameter, form
field and request header it can reach, then poisons each one and confirms what
actually fires - SSTI, SQL
injection (error and time based), reflected XSS, LFI/path traversal, OS command
injection and open redirect. Every decision is made by diffing against the
parameter's own baseline, so a database error that was there anyway or a marker
that comes back HTML-encoded never counts as a hit. Pure Ruby stdlib, so it
runs wherever Ruby does.

<img src="docs/screenshot.png" alt="REAPER confirming SSTI RCE, SQLi and SSRF against the bundled lab" width="820">

## What it checks

| Class | How it is confirmed |
|-------|---------------------|
| SSTI | `{{111*111}}` and friends evaluate to `12321`, then the engine is fingerprinted and RCE attempted |
| SQLi | a DB error (or a 5s sleep, twice) confirms it, then the DBMS is fingerprinted and the version extracted |
| NoSQLi | a MongoDB/driver error surfaces from an operator or broken quote |
| XSS | a raw `<>` marker is reflected without encoding |
| LFI / path traversal | `/etc/passwd` content (`root:...:0:0:`) comes back |
| Command injection | a `sleep 5` payload delays the response, confirmed twice |
| SSRF | a `file://` url is dereferenced and its body leaks back in-band |
| Blind SSRF | a url-shaped parameter triggers a callback to the built-in OOB listener |
| XXE | an external entity reads `/etc/passwd` in-band, or calls back out-of-band |
| Mass assignment | an unexpected privileged JSON field (`is_admin`, `role`, ...) is bound and echoed |
| CRLF | a CR/LF in a parameter splits out an attacker header in the response |
| Open redirect | a poisoned `Location:` points at an attacker host |

## WAFs and rate limits

Every request funnels through one client, so pacing and retries apply
everywhere - crawl, checks, login. A 429/503 is retried with exponential
backoff (honouring `Retry-After`) up to `--retry` times, 2 by default. `--rate`
caps requests per second across all workers, `--delay` spaces them per worker,
and `--jitter` randomises that delay so the cadence is not a clean pattern. When
the target pushes back reaper fingerprints the WAF (Cloudflare, Imperva, Akamai,
ModSecurity and friends) and, at the end of the run, tells you it was throttled.

```sh
bin/reaper http://target/ --rate 10 --delay 0.2 --jitter 0.4   # gentle
bin/reaper http://target/ --retry 5                            # ride out 429s
```

## Authenticated scans

Give reaper a login flow and it runs it first, holds the session, and every
request after - the crawl and all four surfaces - inherits it.

```sh
# cookie session from a form login
bin/reaper http://target/dashboard \
  --login http://target/login --login-data 'user=admin&pass=pw'

# bearer token pulled out of a JSON login response
bin/reaper http://api/v1/me --data '{"q":"x"}' \
  --login http://api/v1/auth --login-data '{"user":"a","pass":"b"}' --login-token token

# a login guarded by a synchroniser CSRF token (Django, Rails, ASP.NET, Laravel)
bin/reaper http://target/app \
  --login http://target/login --login-data 'user=admin&pass=pw' --csrf
```

Credentials are auto-detected as JSON or form-encoded (`@file` reads them from
disk). With `--csrf`, reaper GETs the form first, scrapes the hidden anti-CSRF
token and carries the form-page cookie into the POST. The captured session
cookie and any `--login-token` bearer are merged into the request headers, so
they stack with `-H` and apply across query, form, header and JSON-body
injection.

## Out-of-band (blind SSRF / XXE)

Blind bugs never show in the response - the only proof is the target reaching
back. Reaper carries its own listener: it mints a unique token per payload,
embeds it in a callback url, and correlates any hit to the injection that
caused it. On a local run it needs no setup and hands out
`http://127.0.0.1:8899/<token>` urls. For a real engagement point it at a host
the target can reach:

```sh
# listener on all interfaces, callback url the target actually resolves
bin/reaper https://target/ --oob-bind 0.0.0.0:80 --oob-url http://oob.your-domain.com

# also catch DNS-only egress (needs the zone delegated to this box)
bin/reaper https://target/ --oob-bind 0.0.0.0:53 --oob-domain oob.your-domain.com --oob-ip <public-ip>

bin/reaper https://target/ --no-oob            # turn the listener off
```

Time-based checks fire a control request first, then require the delay to
reproduce on two separate shots before reporting, which kills network-jitter
false positives.

When SSTI is confirmed, reaper escalates: it reads the winning delimiter,
fingerprints the engine (Jinja2, Twig, Nunjucks, Smarty, ERB, Freemarker,
Spring EL, Ruby) and fires an engine-specific payload that runs `id`. If the
`uid=...` output comes back it reports a separate critical `SSTI RCE` finding
naming the engine and carrying the command output.

SQL injection escalates the same way: the DBMS is fingerprinted (from the error
signature, or from the sleep syntax that worked for a blind hit) and, for
error-based bugs, the version is pulled out with a marker-wrapped payload
(`SQLi (data extraction)`). On MySQL it goes further with a UNION dump - it
finds the column count, the visible column, then reads the table names, the
columns of the most interesting table and a few rows straight out of
`information_schema` (`SQLi (UNION dump)`). Pass `--no-exploit` to stop at
confirmation for all of it.

## Requirements

Ruby >= 3.0. No gems to run.

## Install

```sh
git clone <your-repo> reaper
cd reaper
chmod +x bin/reaper
ln -s "$PWD/bin/reaper" ~/.local/bin/reaper   # optional, puts it on PATH
```

## Usage

```sh
bin/reaper http://target/search?q=x            # scan a single parameterised url
bin/reaper target.com -d 2                      # crawl two levels deep first
bin/reaper http://target/ --only sqli,ssti      # run a subset of checks
bin/reaper http://target/ -t 16                 # more workers
bin/reaper http://target/ -o report.json        # write a JSON report
bin/reaper http://target/ -H "Cookie: sid=..."  # authenticated scan
bin/reaper http://target/ --proxy http://127.0.0.1:8080  # through Burp
bin/reaper http://api/v1/search --data '{"q":"x"}'  # JSON API endpoint
```

## API targets (JSON bodies)

The crawler only sees HTML, so JSON APIs are driven by hand: pass a sample body
with `--data` (inline or `@file`) and reaper flattens it to leaf paths, poisons
each field one at a time - nested objects and array elements included - and
rebuilds the document per request. Every check runs against the fields, and a
reflected `<>` in a JSON response is not counted as XSS. The mass-assignment
check additionally adds privileged fields the body never had and reports the
ones the API binds and echoes back.

```sh
bin/reaper http://api/v1/search --data '{"q":"x","filter":{"id":1}}'
bin/reaper http://api/v1/item   --data @body.json --method patch
```

## Flags

```
-u, --url URL          target url (also accepted as a positional arg)
-d, --depth N          crawl depth (default 1)
    --data DATA        JSON body to inject into (or @file); switches to API mode
    --method M         http method for --data: post (default), put, patch, delete
    --no-headers       skip injecting into request headers
-t, --threads N        concurrent workers (default 8)
-T, --timeout SEC      per-request timeout (default 12)
    --delay SEC        delay before each request per worker (default 0)
    --jitter FRAC      randomise --delay by +/- this fraction, e.g. 0.3
    --rate N           cap total requests per second across all workers
    --retry N          retry 429/503 up to N times with backoff (default 2)
    --only a,b,c       run only these checks: ssti, sqli, nosqli, xss, lfi, cmdi, ssrf, blind-ssrf, xxe, mass-assign, crlf, redirect
-H, --header 'K: V'    extra request header, repeatable
-A, --user-agent UA    custom user agent
    --proxy URL        route requests through an http proxy
    --secure           verify TLS certificates (off by default)
    --no-exploit       confirm SSTI only, skip the engine fingerprint + RCE step
    --login URL        log in (POST) before scanning and hold the session
    --login-data DATA  credentials for --login: JSON or form-encoded (or @file)
    --login-token PATH pull a bearer token from this JSON field of the response
    --csrf             scrape the anti-CSRF token from the login form first
    --csrf-url URL     page to scrape the token from (default: the --login url)
    --csrf-field NAME  exact hidden field name of the token (default: auto-detect)
    --oob-bind H:PORT  OOB listener bind (default 127.0.0.1:8899)
    --oob-url URL      callback base url the target reaches (default http://<bind>)
    --oob-domain DOM   enable subdomain tokens + DNS catcher (needs the zone delegated)
    --oob-ip IP        A record the DNS catcher answers with
    --no-oob           disable the out-of-band listener (blind checks off)
-o, --output FILE      write a JSON report
    --no-banner        suppress the banner
```

## Try it against the bundled lab

There is a deliberately vulnerable target under `lab/` so you can see real
findings without touching anything you do not own. It binds to localhost only.

```sh
ruby lab/vulnserver.rb            # terminal 1: http://127.0.0.1:8000
bin/reaper http://127.0.0.1:8000  # terminal 2: scan it
```

The lab reaches back to the OOB listener over localhost, so the blind SSRF and
blind XXE findings fire end to end in the local run - no public host needed.

The command-injection endpoint in the lab is simulated - it sleeps on shell
metacharacters instead of shelling out, so running the lab never executes
injected input.

## Development

No runtime gems; the tests run on minitest and rake, both shipped with Ruby.

```sh
rake test          # boots the lab and drives the real engine against it
```

The suite stands up `lab/vulnserver.rb` on a loopback port, crawls it and
asserts every check class - in-band and out-of-band - still confirms. CI runs
the same on every push.

## Scope

Active scanner: it sends attack traffic. Only run it against systems you are
authorised to test.
