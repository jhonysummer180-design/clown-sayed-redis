#!/usr/bin/env python3
"""
nmap_redis_extract.py

- Scans a directory of Nmap XML files (default /scan).
- Keeps only XML files whose nmaprun 'start' epoch is within the last 30 days.
- Parses hosts/ports from each XML.
- Optionally tests Redis on candidate ports (default: only port 6379 or service name 'redis').
- Writes one JSON extract per XML file into the 'extract' folder and an aggregated monthly JSON.

Usage:
    python nmap_redis_extract.py
    python nmap_redis_extract.py --scan-dir /scan --extract-dir extract --only-redis True --test-redis True --timeout 2 --workers 20
"""

import os
import sys
import json
import socket
import time
import argparse
import concurrent.futures
from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

# Optional redis usage
try:
    import redis
except Exception:
    redis = None  # will handle gracefully if testing is requested

# ---- Utility functions ----

def epoch_to_dt(epoch_s):
    try:
        return datetime.utcfromtimestamp(int(epoch_s))
    except Exception:
        return None

def parse_nmap_xml_file(path):
    """
    Parse an nmap XML file and return a dict:
    {
      'file': basename,
      'path': fullpath,
      'scan_start_epoch': <int or None>,
      'scan_start': ISO8601 or None,
      'hosts': [
         {'ip': 'x.x.x.x', 'hostnames': [...], 'ports': [{'port':int,'protocol':str,'state':str,'service':str}]}
      ]
    }
    """
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        raise RuntimeError(f"XML parse error for {path}: {e}")

    root = tree.getroot()
    start_attr = root.get('start')
    scan_start_dt = epoch_to_dt(start_attr) if start_attr else None
    scan_start_iso = scan_start_dt.isoformat() + 'Z' if scan_start_dt else None

    hosts = []
    # nmap XML can list <host> or <hosthint> entries; we'll look for both
    for host in root.findall('.//host'):
        # skip host entries that are "down"
        status_el = host.find('status')
        if status_el is not None and status_el.get('state') == 'down':
            continue

        ip = None
        hostnames = []
        for a in host.findall('address'):
            if a.get('addrtype') in ('ipv4', 'ipv6'):
                ip = a.get('addr')
                break
        # hostnames
        hns = host.find('hostnames')
        if hns is not None:
            for hn in hns.findall('hostname'):
                name = hn.get('name')
                if name:
                    hostnames.append(name)

        ports_list = []
        ports_el = host.find('ports')
        if ports_el is not None:
            for p in ports_el.findall('port'):
                portid = p.get('portid')
                protocol = p.get('protocol')
                state_el = p.find('state')
                state = state_el.get('state') if state_el is not None else None
                service_el = p.find('service')
                service = service_el.get('name') if service_el is not None else None
                try:
                    portid_i = int(portid)
                except Exception:
                    portid_i = None
                ports_list.append({
                    'port': portid_i,
                    'protocol': protocol,
                    'state': state,
                    'service': service
                })

        # Some nmap output uses <hosthint> entries — capture those too
        if ip:
            hosts.append({
                'ip': ip,
                'hostnames': hostnames,
                'ports': ports_list
            })

    # Also check for hosthint blocks (some scans include hosthint outside <host> tags)
    for hint in root.findall('.//hosthint'):
        addr_el = hint.find('address')
        if addr_el is not None:
            ip = addr_el.get('addr')
            # hosthint typically doesn't have ports; include with empty ports
            if ip and not any(h['ip'] == ip for h in hosts):
                hosts.append({'ip': ip, 'hostnames': [], 'ports': []})

    return {
        'file': os.path.basename(path),
        'path': os.path.abspath(path),
        'scan_start_epoch': int(start_attr) if start_attr and start_attr.isdigit() else None,
        'scan_start': scan_start_iso,
        'hosts': hosts
    }

def collect_xml_files(scan_dir):
    xmls = []
    for fname in sorted(os.listdir(scan_dir)):
        if fname.lower().endswith('.xml'):
            xmls.append(os.path.join(scan_dir, fname))
    return xmls

def build_targets_from_parsed(parsed, only_redis=True):
    """
    From parsed file dict return list of targets:
      [{'ip': ip, 'port': port, 'service': service, 'nmap_state': state}]
    If only_redis True: include ports where port==6379 or service=='redis'
    Otherwise include all ports where state=='open' or port is present.
    """
    targets = []
    for h in parsed['hosts']:
        ip = h['ip']
        for p in h['ports']:
            port = p.get('port')
            service = p.get('service')
            state = p.get('state')
            if port is None:
                continue
            if only_redis:
                is_redis = (port == 6379) or (service and service.lower() == 'redis')
                if not is_redis:
                    continue
            else:
                # if not only_redis, include only open by default (but include if state missing)
                if state and state.lower() != 'open':
                    continue
            targets.append({'ip': ip, 'port': int(port), 'service': service, 'nmap_state': state})
    # dedupe
    seen = set()
    uniq = []
    for t in targets:
        key = (t['ip'], t['port'])
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    return uniq

def tcp_connect_ok(ip, port, timeout):
    sock = None
    try:
        family = socket.AF_INET6 if ':' in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        return True, None
    except Exception as e:
        return False, repr(e)
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

def test_redis_connection(ip, port, timeout):
    """
    Try raw TCP then optionally Redis PING/INFO if redis lib available.
    Returns a dict with results.
    """
    start = time.time()
    r = {
        'ip': ip,
        'port': port,
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'tcp_ok': False,
        'tcp_error': None,
        'redis_reachable': False,
        'redis_ping': None,
        'redis_info_sample': None,
        'rtt_seconds': None,
        'error': None
    }
    ok, terr = tcp_connect_ok(ip, port, timeout)
    r['tcp_ok'] = ok
    r['tcp_error'] = terr
    if not ok:
        r['rtt_seconds'] = time.time() - start
        return r

    # If redis package present, attempt PING
    if redis is None:
        r['error'] = "redis_library_missing"
        r['rtt_seconds'] = time.time() - start
        return r

    try:
        client = redis.Redis(host=ip, port=port, socket_connect_timeout=timeout, socket_timeout=timeout, decode_responses=True)
        ping_start = time.time()
        pong = client.ping()
        ping_end = time.time()
        r['redis_reachable'] = bool(pong)
        r['redis_ping'] = 'PONG' if pong else None
        r['rtt_seconds'] = ping_end - start
        if pong:
            # try small info sample (server section)
            try:
                info = client.info(section='server')
                allowed = ['redis_version', 'os', 'arch_bits']
                sample = {k: info.get(k) for k in allowed if k in info}
                r['redis_info_sample'] = sample
            except Exception as einfo:
                r.setdefault('meta', {})['info_error'] = repr(einfo)
    except Exception as e:
        r['error'] = f"redis_error: {repr(e)}"
        if r['rtt_seconds'] is None:
            r['rtt_seconds'] = time.time() - start
    return r

# ---- Main script ----

def main():
    parser = argparse.ArgumentParser(description="Extract recent Nmap XMLs and optionally test Redis; save extracts to a folder.")
    parser.add_argument('--scan-dir', default='/scan', help="Directory containing nmap .xml files (default /scan)")
    parser.add_argument('--extract-dir', default='extract', help="Output folder for JSON extracts (default 'extract')")
    parser.add_argument('--days', type=int, default=30, help="How many days back to consider 'last month' (default 30)")
    parser.add_argument('--only-redis', type=lambda s: s.lower() in ('1','true','yes','y'), default=True,
                        help="If true (default) only target Redis-like ports (6379 or service='redis'). Set False to test all open ports.")
    parser.add_argument('--test-redis', type=lambda s: s.lower() in ('1','true','yes','y'), default=False,
                        help="If true, perform Redis PING/INFO tests (requires 'redis' python package). Default: False")
    parser.add_argument('--timeout', type=float, default=2.0, help="Socket/connect timeout seconds (default 2.0)")
    parser.add_argument('--workers', type=int, default=20, help="Worker threads for concurrency (default 20)")
    args = parser.parse_args()

    scan_dir = args.scan_dir
    extract_dir = args.extract_dir
    days_back = args.days
    only_redis = args.only_redis
    do_test_redis = args.test_redis
    timeout = args.timeout
    workers = args.workers

    if do_test_redis and redis is None:
        print("Warning: redis python package not installed. Install with: pip install redis", file=sys.stderr)
        # Continue but tests will be skipped/marked as missing

    if not os.path.isdir(scan_dir):
        print(f"Scan directory not found: {scan_dir}", file=sys.stderr)
        sys.exit(2)

    os.makedirs(extract_dir, exist_ok=True)

    xml_files = collect_xml_files(scan_dir)
    if not xml_files:
        print(f"No XML files found in {scan_dir}", file=sys.stderr)
        sys.exit(0)

    cutoff = datetime.utcnow() - timedelta(days=days_back)

    aggregated_targets = []
    aggregated_meta = {
        'scanned_path': os.path.abspath(scan_dir),
        'generated_at': datetime.utcnow().isoformat() + 'Z',
        'cutoff': cutoff.isoformat() + 'Z',
        'files_processed': 0,
        'files_included': 0
    }

    for xml_path in xml_files:
        try:
            parsed = parse_nmap_xml_file(xml_path)
        except Exception as e:
            print(f"Failed parsing {xml_path}: {e}", file=sys.stderr)
            continue

        aggregated_meta['files_processed'] += 1

        # Determine whether this file's scan start is within cutoff
        scan_start_dt = None
        if parsed['scan_start_epoch']:
            scan_start_dt = epoch_to_dt(parsed['scan_start_epoch'])
        elif parsed['scan_start']:
            try:
                scan_start_dt = datetime.fromisoformat(parsed['scan_start'].replace('Z','+00:00'))
            except Exception:
                scan_start_dt = None

        if not scan_start_dt:
            # if no timestamp, skip (we treat as not recent)
            print(f"Skipping {parsed['file']}: no scan start timestamp", file=sys.stderr)
            continue

        if scan_start_dt < cutoff:
            print(f"Skipping {parsed['file']}: scan start {scan_start_dt.isoformat()} older than cutoff {cutoff.isoformat()}", file=sys.stderr)
            continue

        # Include this file
        aggregated_meta['files_included'] += 1

        # Build targets from parsed file
        targets = build_targets_from_parsed(parsed, only_redis=only_redis)

        # If testing requested, run tests concurrently
        results = []
        if do_test_redis and targets:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                fut_map = { ex.submit(test_redis_connection, t['ip'], t['port'], timeout): t for t in targets }
                for fut in concurrent.futures.as_completed(fut_map):
                    meta = fut_map[fut]
                    try:
                        res = fut.result()
                    except Exception as e:
                        res = {
                            'ip': meta['ip'],
                            'port': meta['port'],
                            'timestamp': datetime.utcnow().isoformat() + 'Z',
                            'error': f'worker_exception: {repr(e)}'
                        }
                    res['nmap_service'] = meta.get('service')
                    res['nmap_state'] = meta.get('nmap_state')
                    results.append(res)
        else:
            # No tests — create minimal records from targets
            nowiso = datetime.utcnow().isoformat() + 'Z'
            for t in targets:
                results.append({
                    'ip': t['ip'],
                    'port': t['port'],
                    'timestamp': nowiso,
                    'tcp_ok': None,
                    'redis_reachable': None,
                    'nmap_service': t.get('service'),
                    'nmap_state': t.get('nmap_state')
                })

        # Build per-file report
        report = {
            'source_file': parsed['file'],
            'source_path': parsed['path'],
            'scan_start': parsed['scan_start'],
            'scan_start_epoch': parsed['scan_start_epoch'],
            'extracted_at': datetime.utcnow().isoformat() + 'Z',
            'targets_count': len(results),
            'targets': sorted(results, key=lambda x: (x.get('ip',''), int(x.get('port',0))))
        }

        # Save per-file JSON: name <origname>_extract_<YYYYMMDD_HHMMSS>.json
        stamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        out_fname = f"{os.path.splitext(parsed['file'])[0]}_extract_{stamp}.json"
        out_path = os.path.join(extract_dir, out_fname)
        try:
            with open(out_path, 'w') as of:
                json.dump(report, of, indent=2)
            print(f"Saved extract: {out_path}")
        except Exception as e:
            print(f"Failed to write {out_path}: {e}", file=sys.stderr)

        # Add to aggregated list (include minimal info)
        for r in results:
            r_meta = {
                'source_file': parsed['file'],
                'scan_start': parsed['scan_start'],
                'ip': r.get('ip'),
                'port': r.get('port'),
                'timestamp': r.get('timestamp'),
                'tcp_ok': r.get('tcp_ok'),
                'redis_reachable': r.get('redis_reachable'),
                'nmap_service': r.get('nmap_service'),
                'nmap_state': r.get('nmap_state'),
                'rtt_seconds': r.get('rtt_seconds'),
                'error': r.get('error')
            }
            aggregated_targets.append(r_meta)

    # After processing all files, write aggregated monthly file if any included
    if aggregated_meta['files_included'] > 0:
        now = datetime.utcnow()
        month_tag = f"{now.year}_{now.month:02d}"
        agg_name = f"aggregate_{month_tag}.json"
        agg_path = os.path.join(extract_dir, agg_name)
        aggregated_report = {
            'meta': aggregated_meta,
            'targets': aggregated_targets
        }
        try:
            with open(agg_path, 'w') as af:
                json.dump(aggregated_report, af, indent=2)
            print(f"Saved aggregate: {agg_path}")
        except Exception as e:
            print(f"Failed to write aggregate {agg_path}: {e}", file=sys.stderr)
    else:
        print("No recent XML files included; nothing aggregated.", file=sys.stderr)

if __name__ == '__main__':
    main()

