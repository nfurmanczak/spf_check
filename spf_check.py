#!/usr/bin/env python3
"""
SPF Record Checker - RFC 7208 (https://datatracker.ietf.org/doc/html/rfc7208)

Checks whether an IP address is authorized by a domain's SPF records.
Recursively follows all include: and redirect= entries, resolves a/mx mechanisms.

Usage:
    python spf_check.py <ip> <domain> [--debug]

Exit codes:
    0 - pass or neutral
    1 - fail or softfail
    2 - error (no SPF record, permerror, temperror)
"""

import argparse
import ipaddress
import random
import socket
import struct
import sys
from typing import Optional


PASS      = "pass"
FAIL      = "fail"
SOFTFAIL  = "softfail"
NEUTRAL   = "neutral"
NONE      = "none"
PERMERROR = "permerror"
TEMPERROR = "temperror"

QUALIFIER_TO_RESULT: dict[str, str] = {
    '+': PASS,
    '-': FAIL,
    '~': SOFTFAIL,
    '?': NEUTRAL,
}

MAX_DNS_LOOKUPS = 10   # RFC 7208, section 4.6.4


# ─── Exception classes ────────────────────────────────────────────────────────

class SPFPermError(Exception):
    """Permanent SPF error - requires manual DNS correction."""

class SPFTempError(Exception):
    """Temporary SPF error - retry may succeed."""


# DNS record types
_T_A    = 1
_T_PTR  = 12
_T_MX   = 15
_T_TXT  = 16
_T_AAAA = 28
_CLASS_IN = 1

_DNS_PORT    = 53
_DNS_TIMEOUT = 5.0


def _get_nameservers() -> list[str]:
    """Reads DNS servers from /etc/resolv.conf. Fallback: 8.8.8.8 and 1.1.1.1."""
    servers: list[str] = []
    try:
        with open('/etc/resolv.conf') as fh:
            for line in fh:
                line = line.strip()
                if line.startswith('nameserver'):
                    parts = line.split()
                    if len(parts) >= 2:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers or ['8.8.8.8', '1.1.1.1']


def _encode_name(name: str) -> bytes:
    """Encodes a domain name into DNS wire format."""
    out = b''
    for label in name.rstrip('.').split('.'):
        encoded = label.encode('ascii')
        out += bytes([len(encoded)]) + encoded
    return out + b'\x00'


def _build_query(name: str, qtype: int) -> tuple[bytes, int]:
    """Builds a DNS query packet. Returns (packet, query_id)."""
    qid = random.randint(1, 65535)
    header = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack('!HH', qtype, _CLASS_IN)
    return header + question, qid


def _parse_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """
    Parses a DNS name including pointer compression.
    Returns (name, offset_after_name).
    """
    if depth > 20:
        raise SPFTempError("DNS name: too many compression pointers")
    labels: list[str] = []
    jumped = False
    end_offset = -1

    while True:
        if offset >= len(data):
            raise SPFTempError("DNS response: name reads past end of packet")
        length = data[offset]

        if length == 0:
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            # Compression pointer
            if offset + 1 >= len(data):
                raise SPFTempError("DNS response: incomplete compression pointer")
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = ptr
            depth += 1
            if depth > 20:
                raise SPFTempError("DNS name: compression pointer loop")
        else:
            offset += 1
            if offset + length > len(data):
                raise SPFTempError("DNS response: label reads past end of packet")
            labels.append(data[offset:offset + length].decode('ascii', errors='replace'))
            offset += length

    final_offset = end_offset if jumped else offset
    return '.'.join(labels), final_offset


def _parse_rdata(data: bytes, offset: int, rtype: int, rdlength: int):
    """Parses RDATA based on record type."""
    raw = data[offset:offset + rdlength]

    if rtype == _T_A and rdlength == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if rtype == _T_AAAA and rdlength == 16:
        return socket.inet_ntop(socket.AF_INET6, raw)
    if rtype == _T_PTR:
        name, _ = _parse_name(data, offset)
        return name
    if rtype == _T_MX and rdlength >= 3:
        preference = struct.unpack('!H', raw[:2])[0]
        exchange, _ = _parse_name(data, offset + 2)
        return (preference, exchange)
    if rtype == _T_TXT:
        # TXT: sequence of length-prefixed strings, concatenated
        strings: list[str] = []
        pos = 0
        while pos < rdlength:
            slen = raw[pos]
            pos += 1
            strings.append(raw[pos:pos + slen].decode('utf-8', errors='replace'))
            pos += slen
        return ''.join(strings)

    return None


def _send_udp(query: bytes, server: str) -> bytes:
    """Sends a DNS query via UDP, returns response bytes."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(_DNS_TIMEOUT)
        sock.sendto(query, (server, _DNS_PORT))
        return sock.recv(65535)


def _send_tcp(query: bytes, server: str) -> bytes:
    """Sends a DNS query via TCP (fallback for truncated UDP responses)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(_DNS_TIMEOUT)
        sock.connect((server, _DNS_PORT))
        # TCP: prepend 2-byte length
        msg = struct.pack('!H', len(query)) + query
        sock.sendall(msg)
        raw_len = sock.recv(2)
        if len(raw_len) < 2:
            raise OSError("TCP DNS: missing length header")
        resp_len = struct.unpack('!H', raw_len)[0]
        resp = b''
        while len(resp) < resp_len:
            chunk = sock.recv(resp_len - len(resp))
            if not chunk:
                break
            resp += chunk
        return resp


def dns_resolve(name: str, rtype: int) -> list:
    """
    Resolves a DNS name for the given record type.
    Returns a list of parsed RDATA values.
    Raises SPFTempError on DNS errors.
    """
    servers = _get_nameservers()
    query, qid = _build_query(name, rtype)
    last_error = "No DNS server reachable"

    for server in servers:
        try:
            try:
                response = _send_udp(query, server)
            except socket.timeout:
                last_error = f"Timeout from {server}"
                continue

            if len(response) < 12:
                continue

            resp_id, flags, qdcount, ancount, _, _ = struct.unpack(
                '!HHHHHH', response[:12]
            )
            if resp_id != qid:
                continue

            # TC bit set (truncated) -> retry over TCP
            if flags & 0x0200:
                try:
                    response = _send_tcp(query, server)
                    if len(response) < 12:
                        continue
                    resp_id, flags, qdcount, ancount, _, _ = struct.unpack(
                        '!HHHHHH', response[:12]
                    )
                    if resp_id != qid:
                        continue
                except OSError:
                    pass

            rcode = flags & 0x000F
            if rcode == 3:    # NXDOMAIN
                return []
            if rcode != 0:
                last_error = f"DNS RCODE {rcode} from {server}"
                continue

            # Skip question section
            offset = 12
            for _ in range(qdcount):
                _, offset = _parse_name(response, offset)
                offset += 4   # QTYPE + QCLASS

            # parse answer section
            results = []
            for _ in range(ancount):
                _, offset = _parse_name(response, offset)
                if offset + 10 > len(response):
                    break
                ans_type, _, _, rdlength = struct.unpack(
                    '!HHIH', response[offset:offset + 10]
                )
                offset += 10
                if ans_type == rtype:
                    val = _parse_rdata(response, offset, rtype, rdlength)
                    if val is not None:
                        results.append(val)
                offset += rdlength

            return results

        except SPFTempError:
            raise
        except Exception as exc:
            last_error = str(exc)
            continue

    raise SPFTempError(f"DNS resolution failed for '{name}': {last_error}")


def _make_ptr_name(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """Converts an IP address into the PTR lookup name."""
    if isinstance(ip, ipaddress.IPv4Address):
        parts = str(ip).split('.')
        return '.'.join(reversed(parts)) + '.in-addr.arpa'
    else:
        full = ip.exploded.replace(':', '')  
        return '.'.join(reversed(full)) + '.ip6.arpa'


def dns_query(name: str, rtype: int, ctx: dict) -> list:
    """DNS query with RFC 7208 lookup counting."""
    ctx['lookups'] += 1
    if ctx['lookups'] > MAX_DNS_LOOKUPS:
        raise SPFPermError(f"DNS lookup limit ({MAX_DNS_LOOKUPS}) exceeded")
    return dns_resolve(name, rtype)


def get_spf_record(domain: str) -> Optional[str]:
    """
    Fetches the SPF TXT record for a domain (does NOT count toward lookup limit).
    Raises SPFPermError if multiple v=spf1 records are found.
    Returns None if no SPF record exists.
    """
    try:
        all_txt = dns_resolve(domain, _T_TXT)
    except SPFTempError:
        raise

    spf_records = [t for t in all_txt if t.lower().startswith('v=spf1')]

    if len(spf_records) == 0:
        return None
    if len(spf_records) > 1:
        raise SPFPermError(
            f"Multiple SPF records found for {domain} (permerror per RFC 7208)"
        )
    return spf_records[0]


def parse_qualifier(token: str) -> tuple[str, str]:
    """Splits qualifier (+/-/~/?) from mechanism body."""
    if token and token[0] in QUALIFIER_TO_RESULT:
        return token[0], token[1:]
    return '+', token


def parse_domain_cidr(value: str, default_domain: str) -> tuple[str, int, int]:
    """
    Parses 'domain/cidr4/cidr6' notation (RFC 7208, section 5.1).
    Examples:
        ''               -> (default_domain, 32, 128)
        '/24'            -> (default_domain, 24, 128)
        '/24/64'         -> (default_domain, 24, 64)
        'foo.com/24/64'  -> ('foo.com', 24, 64)
    """
    parts = value.split('/')
    domain = parts[0] if parts[0] else default_domain
    try:
        cidr4 = int(parts[1]) if len(parts) > 1 and parts[1] else 32
        cidr6 = int(parts[2]) if len(parts) > 2 and parts[2] else 128
    except ValueError as exc:
        raise SPFPermError(f"Invalid CIDR notation in '{value}': {exc}")
    return domain, cidr4, cidr6


#  IP matching 

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


def ip_in_network(ip: IPAddr, addr_str: str, prefix_len: int) -> bool:
    """Checks whether ip falls within the addr_str/prefix_len network."""
    try:
        net = ipaddress.ip_network(f"{addr_str}/{prefix_len}", strict=False)
        return ip in net
    except (ValueError, TypeError):
        return False


def matches_addr_records(ip: IPAddr, domain: str,
                         cidr4: int, cidr6: int,
                         ctx: dict,
                         collector: Optional[list] = None) -> bool:
    """
    Checks whether ip matches an A or AAAA record of the domain.
    collector: if provided, all resolved IPs are appended to it.
    """
    if isinstance(ip, ipaddress.IPv4Address):
        addrs = dns_query(domain, _T_A, ctx)
        if collector is not None:
            for a in addrs:
                net = f"{a}/{cidr4}" if cidr4 < 32 else a
                collector.append(('A', net))
        for addr in addrs:
            if ip_in_network(ip, addr, cidr4):
                return True
    else:
        addrs = dns_query(domain, _T_AAAA, ctx)
        if collector is not None:
            for a in addrs:
                net = f"{a}/{cidr6}" if cidr6 < 128 else a
                collector.append(('AAAA', net))
        for addr in addrs:
            if ip_in_network(ip, addr, cidr6):
                return True
    return False


def matches_mx_records(ip: IPAddr, domain: str,
                        cidr4: int, cidr6: int,
                        ctx: dict,
                        collector: Optional[list] = None) -> bool:
    """
    Checks whether ip matches an A/AAAA record of any MX host for the domain.
    Two-step resolution: MX -> A/AAAA (RFC 7208, section 5.4).
    collector: if provided, MX hosts and their IPs are appended to it.
    """
    mx_records = dns_query(domain, _T_MX, ctx)
    if not mx_records:
        return False

    matched_any = False
    for _, mx_host in sorted(mx_records):
        host_ips: Optional[list] = [] if collector is not None else None
        matched = matches_addr_records(ip, mx_host, cidr4, cidr6, ctx,
                                       collector=host_ips)
        if collector is not None:
            collector.append(('MX', mx_host, host_ips, matched))
        if matched:
            if collector is None:
                return True   # Early exit when not in debug mode
            matched_any = True

    return matched_any


#  Mechanism evaluation 

def eval_mechanism(mech: str, domain: str, ip: IPAddr,
                   ctx: dict, visited: frozenset,
                   mech_finding: Optional[dict] = None) -> Optional[bool]:
    """
    Evaluates a single SPF mechanism (qualifier already stripped).
    mech_finding: if provided (debug mode), details are collected there.

    Returns:
        True  - mechanism matched
        False - mechanism did not match
        None  - modifier (redirect=/exp=), skip
    """
    lower = mech.lower()
    collector: Optional[list] = mech_finding['details'] if mech_finding else None

    #  Modifiers
    if lower.startswith('redirect=') or lower.startswith('exp='):
        return None

    if lower == 'all':
        return True

    if lower.startswith('ip4:'):
        if not isinstance(ip, ipaddress.IPv4Address):
            if collector is not None:
                collector.append(('info', 'IPv6 address, ip4 mechanism skipped'))
            return False
        spec = mech[4:]
        addr = spec.split('/')[0]
        prefix = int(spec.split('/')[1]) if '/' in spec else 32
        if collector is not None:
            collector.append(('ip4', f"{addr}/{prefix}"))
        return ip_in_network(ip, addr, prefix)

    if lower.startswith('ip6:'):
        if not isinstance(ip, ipaddress.IPv6Address):
            if collector is not None:
                collector.append(('info', 'IPv4 address, ip6 mechanism skipped'))
            return False
        spec = mech[4:]
        addr = spec.split('/')[0]
        prefix = int(spec.split('/')[1]) if '/' in spec else 128
        if collector is not None:
            collector.append(('ip6', f"{addr}/{prefix}"))
        return ip_in_network(ip, addr, prefix)

    if lower == 'a' or lower.startswith('a:') or lower.startswith('a/'):
        rest = mech[1:]
        if rest.startswith(':'):
            rest = rest[1:]
        target, cidr4, cidr6 = parse_domain_cidr(rest, domain)
        return matches_addr_records(ip, target, cidr4, cidr6, ctx, collector)

    if lower == 'mx' or lower.startswith('mx:') or lower.startswith('mx/'):
        rest = mech[2:]
        if rest.startswith(':'):
            rest = rest[1:]
        target, cidr4, cidr6 = parse_domain_cidr(rest, domain)
        return matches_mx_records(ip, target, cidr4, cidr6, ctx, collector)

    if lower.startswith('include:'):
        inc_domain = mech[8:]
        if collector is not None:
            collector.append(('include', inc_domain))
        result, _ = check_spf(ip, inc_domain, ctx, visited,
                               via=f'include:{inc_domain}')
        if result == PASS:
            return True
        if result in (FAIL, SOFTFAIL, NEUTRAL):
            return False
        if result == NONE:
            raise SPFPermError(
                f"include:{inc_domain} has no SPF record (permerror per RFC 7208)"
            )
        if result == PERMERROR:
            raise SPFPermError(f"include:{inc_domain} returned permerror")
        if result == TEMPERROR:
            raise SPFTempError(f"include:{inc_domain} returned temperror")
        return False

    if lower.startswith('exists:'):
        exists_domain = mech[7:]
        records = dns_query(exists_domain, _T_A, ctx)
        if collector is not None:
            collector.append(('exists', exists_domain, records))
        return len(records) > 0

    # ptr is deprecated but maybe used
    if lower == 'ptr' or lower.startswith('ptr:'):
        ptr_domain = mech[4:] if lower.startswith('ptr:') else domain
        try:
            rev_name = _make_ptr_name(ip)
            ptr_records = dns_query(rev_name, _T_PTR, ctx)
            if collector is not None:
                collector.append(('ptr', rev_name, ptr_records))
            rtype_fwd = _T_A if isinstance(ip, ipaddress.IPv4Address) else _T_AAAA
            for ptr_host in ptr_records:
                fwd_records = dns_query(ptr_host, rtype_fwd, ctx)
                if str(ip) in fwd_records:
                    if ptr_host == ptr_domain or ptr_host.endswith('.' + ptr_domain):
                        return True
        except (SPFPermError, SPFTempError):
            raise
        except Exception:
            pass
        return False

    # Unknown mechanism
    return False



def check_spf(ip: IPAddr,
              domain: str,
              ctx: dict,
              visited: frozenset,
              via: str = 'root') -> tuple[str, str]:
    """
    Recursively evaluates SPF records for `domain`.
    Returns (result, explanation).
    """
    if domain in visited:
        raise SPFPermError(f"SPF loop detected: {domain} has already been checked")
    visited = visited | {domain}

    spf = get_spf_record(domain)
    if spf is None:
        return NONE, f"No SPF record for {domain}"

    depth = len(visited) - 1
    domain_finding: Optional[dict] = None
    if ctx.get('debug'):
        domain_finding = {
            'domain':     domain,
            'via':        via,
            'depth':      depth,
            'record':     spf,
            'mechanisms': [],
        }
        ctx['findings'].append(domain_finding)

    tokens = spf.split()[1:]   # skip 'v=spf1'
    redirect_domain: Optional[str] = None

    for token in tokens:
        qualifier, mech = parse_qualifier(token)
        lower_mech = mech.lower()

        if lower_mech.startswith('redirect='):
            redirect_domain = mech[9:]
            # Record redirect as a mechanism entry for debug
            if domain_finding is not None:
                domain_finding['mechanisms'].append({
                    'token':   token,
                    'type':    'redirect',
                    'details': [('redirect', redirect_domain)],
                    'matched': None,
                })
            continue

        # Prepare mechanism entry for debug
        mech_finding: Optional[dict] = None
        if domain_finding is not None:
            mech_finding = {
                'token':   token,
                'type':    lower_mech.split(':')[0].split('/')[0],
                'details': [],
                'matched': False,
            }
            domain_finding['mechanisms'].append(mech_finding)

        try:
            matched = eval_mechanism(mech, domain, ip, ctx, visited, mech_finding)
        except (SPFPermError, SPFTempError):
            raise

        if mech_finding is not None:
            mech_finding['matched'] = matched

        if matched is None:
            continue

        if matched:
            result = QUALIFIER_TO_RESULT[qualifier]
            return result, f"Mechanism: {token}"

    # No mechanism matched -> check redirect
    if redirect_domain:
        ctx['lookups'] += 1
        if ctx['lookups'] > MAX_DNS_LOOKUPS:
            raise SPFPermError(f"DNS lookup limit ({MAX_DNS_LOOKUPS}) exceeded")
        result, explanation = check_spf(ip, redirect_domain, ctx, visited,
                                        via=f'redirect={redirect_domain}')
        if result == NONE:
            raise SPFPermError(
                f"redirect={redirect_domain} has no SPF record (permerror per RFC 7208)"
            )
        # Mark redirect entry as matched
        if domain_finding:
            for mf in domain_finding['mechanisms']:
                if mf['type'] == 'redirect':
                    mf['matched'] = True
        return result, explanation

    return NEUTRAL, "No mechanism matched"


# output for debug mode

def _fmt_detail(detail: tuple) -> str:
    """Formats a single detail entry for debug output."""
    kind = detail[0]

    if kind in ('ip4', 'ip6'):
        return f"{kind.upper()} network : {detail[1]}"

    if kind in ('A', 'AAAA'):
        return f"{kind} record   : {detail[1]}"

    if kind == 'MX':
        mx_host, ips, matched = detail[1], detail[2], detail[3]
        ip_str = ', '.join(v for _, v in ips) if ips else '(no IPs)'
        mark = ' [MATCHED]' if matched else ''
        return f"MX host   : {mx_host}  ->  {ip_str}{mark}"

    if kind == 'include':
        return f"Include   : {detail[1]}  (see below)"

    if kind == 'redirect':
        return f"Redirect  : {detail[1]}  (see below)"

    if kind == 'exists':
        found = ', '.join(detail[2]) if detail[2] else '(no A record found)'
        return f"Exists    : {detail[1]}  ->  {found}"

    if kind == 'ptr':
        ptrs = ', '.join(detail[2]) if detail[2] else '(no PTR records)'
        return f"PTR rev   : {detail[1]}  ->  {ptrs}"

    if kind == 'info':
        return f"Info      : {detail[1]}"

    return str(detail)


def print_debug_findings(findings: list) -> None:
    """Prints all collected SPF entries in a structured tree."""
    W = 60
    print(f"\n{'═' * W}")
    print(f"  DEBUG - All discovered SPF entries")
    print(f"{'═' * W}")

    for df in findings:
        pad = "  " * df['depth']

        via_label = f"  (via {df['via']})" if df['via'] != 'root' else "  [origin domain]"
        print(f"\n{pad}┌─ {df['domain']}{via_label}")
        print(f"{pad}│  Record: {df['record']}")

        if not df['mechanisms']:
            print(f"{pad}│  (no mechanisms)")
        else:
            print(f"{pad}│  Mechanisms:")
            for mf in df['mechanisms']:
                token   = mf['token']
                matched = mf['matched']

                if matched is True:
                    status = ' ✓ MATCHED'
                elif matched is False:
                    status = ''
                else:
                    status = ' (modifier)'

                print(f"{pad}│    {token}{status}")

                for detail in mf['details']:
                    print(f"{pad}│      {_fmt_detail(detail)}")

        print(f"{pad}└{'─' * (W - len(pad) - 1)}")

    print(f"\n{'═' * W}\n")

_RESULT_INFO: dict[str, tuple[str, str]] = {
    PASS:     ("OK", "AUTHORIZED        - IP is allowed to send mail for this domain"),
    FAIL:     ("!!", "NOT AUTHORIZED    - IP is NOT allowed to send for this domain"),
    SOFTFAIL: ("~ ", "SOFTFAIL          - IP is NOT allowed to send for this domain"),
    NEUTRAL:  ("? ", "NEUTRAL           - No policy statement for this IP"),
    NONE:     ("! ", "NO SPF RECORD     - No SPF record found for this domain"),
}

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Checks whether an IP is authorized by a domain's SPF records "
                    "(RFC 7208 compliant, no external dependencies)"
    )
    parser.add_argument('ip',     help='IPv4 or IPv6 address')
    parser.add_argument('domain', help='Domain whose SPF records are checked')
    parser.add_argument(
        '-d','--debug',
        action='store_true',
        help='Show all discovered SPF entries after the check '
             '(domains, mechanisms, resolved IPs/networks)',
    )
    parser.add_argument(
        '-m', '--monitor',
        action='store_true',
        help='Minimal output for monitoring tools. In this mode the script will only return a one-line OK or Error message.',
    )
    args = parser.parse_args()

    try:
        ip = ipaddress.ip_address(args.ip)
    except ValueError:
        print(f"Error: '{args.ip}' is not a valid IPv4 or IPv6 address",
              file=sys.stderr)
        sys.exit(2)

    ctx: dict = {
        'lookups':  0,
        'debug':    args.debug,
        'findings': [],
    }

    try:
        result, explanation = check_spf(ip, args.domain, ctx, frozenset())
    except SPFPermError as exc:
        print(f"\nSPF permanent error: {exc}", file=sys.stderr)
        sys.exit(2)
    except SPFTempError as exc:
        print(f"\nSPF temporary error: {exc}", file=sys.stderr)
        sys.exit(2)

    # Monitor mode: single-line output, no debug tree
    if args.monitor:
        if result == PASS:
            print(f"OK. {args.ip} found in SPF Record of {args.domain}")
            sys.exit(0)
        else:
            print(f"Error. {args.ip} not found in SPF Record of {args.domain}")
            sys.exit(1)

    # Print debug tree before the final result
    if args.debug:
        print_debug_findings(ctx['findings'])

    sep = "-" * 56
    icon, text = _RESULT_INFO.get(result, ("??", result.upper()))

    print(f"\n{sep}")
    print(f"  IP:       {args.ip}")
    print(f"  Domain:   {args.domain}")
    print(f"  Result:   {result.upper()}")
    print(f"  Reason:   {explanation}")
    print(f"  DNS:      {ctx['lookups']}/{MAX_DNS_LOOKUPS} lookups used")
    print(sep)
    print(f"  {icon}  {text}")
    print(sep)

    if result in (PASS, NEUTRAL):
        sys.exit(0)
    elif result in (FAIL, SOFTFAIL):
        sys.exit(1)
    else:
        sys.exit(2)


if __name__ == '__main__':
    main()
