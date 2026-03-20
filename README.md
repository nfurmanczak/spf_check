# SPF Check

A command-line tool written in Python to collect and validate SPF records for a given domain. The script fully resolves the SPF record tree — including all nested `include:` and `redirect=` entries — and checks whether a given IPv4 or IPv6 address is authorized to send mail for that domain.

Implemented in pure Python with no external dependencies. Compliant with [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208).

---

## What it does

SPF records can be spread across many domains through `include:` and `redirect=` mechanisms. A single domain's SPF policy may reference five other domains, each of which references further domains. This tool follows the entire chain recursively and evaluates every mechanism it finds — including direct IP ranges (`ip4`, `ip6`), domain-based lookups (`a`, `mx`), and nested references (`include`, `redirect`).

For each check the tool:

- Fetches the SPF TXT record for the target domain
- Recursively resolves all `include:` and `redirect=` references
- Resolves `a` and `mx` mechanisms to their actual IP addresses
- Checks whether the given IP falls within any authorized network or address
- Reports the final SPF result: `pass`, `fail`, `softfail`, `neutral`, or `none`

---

## Requirements

- Python 3.10 or newer
- No external libraries required

---

## Usage

```
python spf_check.py <ip> <domain> [--debug] [--monitor]
```

### Arguments

| Argument | Description |
|---|---|
| `ip` | IPv4 or IPv6 address to check |
| `domain` | Domain whose SPF records are evaluated |
| `-d`, `--debug` | Show full SPF tree with all resolved entries |
| `-m`, `--monitor` | Minimal one-line output suitable for monitoring tools |

---

## Examples

### Basic check

```
python spf_check.py 1.2.3.4 example.com
```

```
--------------------------------------------------------
  IP:       1.2.3.4
  Domain:   example.com
  Result:   PASS
  Reason:   Mechanism: ip4:1.2.3.0/24
  DNS:      3/10 lookups used
--------------------------------------------------------
  OK  AUTHORIZED        - IP is allowed to send mail for this domain
--------------------------------------------------------
```

### Debug mode

Shows the complete SPF record tree including every mechanism found across all included domains, which IPs and networks were resolved, and which mechanism matched.

```
python spf_check.py 1.2.3.4 example.com --debug
```

```
════════════════════════════════════════════════════════════
  DEBUG - All discovered SPF entries
════════════════════════════════════════════════════════════

┌─ example.com  [origin domain]
│  Record: v=spf1 include:_spf.example.com ~all
│  Mechanisms:
│    include:_spf.example.com
│      Include   : _spf.example.com  (see below)
│    ~all ✓ MATCHED
└───────────────────────────────────────────────────────────

    ┌─ _spf.example.com  (via include:_spf.example.com)
    │  Record: v=spf1 ip4:1.2.3.0/24 ip4:5.6.7.0/24 ~all
    │  Mechanisms:
    │    ip4:1.2.3.0/24 ✓ MATCHED
    │      IP4 network : 1.2.3.0/24
    │    ip4:5.6.7.0/24
    │      IP4 network : 5.6.7.0/24
    │    ~all
    └───────────────────────────────────────────────────────
```

### Monitor mode

Reduces output to a single line. Useful for integration into monitoring systems such as Icinga, Nagios, or similar tools.

```
python spf_check.py 1.2.3.4 example.com --monitor
```

```
OK. 1.2.3.4 found in SPF Record of example.com
```

```
python spf_check.py 9.9.9.9 example.com --monitor
```

```
Error. 9.9.9.9 not found in SPF Record of example.com
```

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | IP is authorized (`pass`) or no policy (`neutral`) |
| `1` | IP is not authorized (`fail`, `softfail`) |
| `2` | Error during evaluation (no SPF record, DNS error, `permerror`, `temperror`) |

In monitor mode, exit code `1` covers all non-pass results including `softfail`, `neutral`, and `none`.

---

## Icinga / Nagios integration

The monitor mode output format and exit codes are compatible with the Icinga/Nagios plugin specification. Example command definition:

```
python /path/to/spf_check.py $ARG1$ $ARG2$ --monitor
```

Where `$ARG1$` is the IP address and `$ARG2$` is the domain.

---

## SPF mechanisms supported

| Mechanism | Description |
|---|---|
| `ip4` | Direct IPv4 address or network (CIDR) |
| `ip6` | Direct IPv6 address or network (CIDR) |
| `a` | A/AAAA records of a domain |
| `mx` | MX records of a domain, resolved to A/AAAA |
| `include` | Recursively includes another domain's SPF policy |
| `redirect` | Delegates the entire SPF policy to another domain |
| `exists` | Matches if a DNS A record exists for a constructed name |
| `ptr` | Reverse DNS validation (deprecated per RFC 7208, still evaluated) |
| `all` | Catch-all, always matches — result depends on qualifier |

### Qualifiers

| Qualifier | Result | Meaning |
|---|---|---|
| `+` | pass | Authorized (default if omitted) |
| `-` | fail | Not authorized |
| `~` | softfail | Probably not authorized, but do not reject |
| `?` | neutral | No assertion |

---

## Limitations

- **Macro expansion** is not supported. Mechanisms using `%{i}`, `%{d}`, etc. (typically in `exists:`) will not be expanded correctly.
- DNS lookups are performed via IPv4 only. Systems without IPv4 connectivity to DNS servers may not work.
- The DNS lookup limit of 10 (per RFC 7208) is enforced. Chains that exceed this limit return `permerror`.
