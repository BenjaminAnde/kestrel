"""Release benchmark driver for scripts/bench.sh --tunnel. Linux only."""
import hashlib
import json
import math
import os
import platform
import re
import signal
import statistics
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

CLIENT, SERVER = (f'ks-bench-{os.getpid()}-{end}' for end in ('c', 's'))
OUTER, INNER = '10.200.0.1', '10.0.0.1'
CLI, SRV = (Path('target/release', name).resolve() for name in ('kestrel', 'kestreld'))
CASES = [('direct', 0), ('direct', 15), ('udp', 0), ('udp-fec', 15), ('tcp', 0)]
os.environ['LC_ALL'] = 'C'


def command(ns, *args):
    return (['ip', 'netns', 'exec', ns] if ns else []) + list(args)


def run(ns, *args, **kw):
    return sp.run(command(ns, *args), text=True, stdout=sp.PIPE, check=True, timeout=10, **kw).stdout


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except sp.TimeoutExpired:
            process.kill()
            process.wait()


def launch(stack, ns, log, *args):
    proc = sp.Popen(command(ns, *args), stdout=stack.enter_context(log.open('w')), stderr=sp.STDOUT)
    stack.callback(stop, proc)
    return proc


def ready(proc, check, log):
    until = time.monotonic() + 10
    while proc.poll() is None and time.monotonic() < until:
        if check():
            return
        time.sleep(0.05)
    raise RuntimeError(f'{log.name} startup failed\n{log.read_text()[-1200:]}')


def setup(stack, tmp):
    for ns in (CLIENT, SERVER):
        run(None, 'ip', 'netns', 'add', ns)
        stack.callback(run, None, 'ip', 'netns', 'del', ns)
    run(None, 'ip', 'link', 'add', 'vc', 'netns', CLIENT, 'type', 'veth', 'peer', 'name', 'vs', 'netns', SERVER)
    for ns, dev, addr in [(SERVER, 'vs', OUTER), (CLIENT, 'vc', '10.200.0.2')]:
        run(ns, 'ip', 'link', 'set', 'lo', 'up')
        run(ns, 'ip', 'address', 'add', addr + '/24', 'dev', dev)
        run(ns, 'ip', 'link', 'set', dev, 'mtu', '1500', 'up')
        run(ns, 'ethtool', '-K', dev, 'tso', 'off', 'gso', 'off', 'gro', 'off')
    keys = dict(line.split(' = ', 1) for line in run(None, CLI, '--genkey', '--host', OUTER).splitlines() if ' = ' in line)
    common = f'''sni = "cloudflare.com"
stealth_psk = "{keys['server_stealth_psk_hex']}"
fallback_addr = "{OUTER}:9443"
allowed_ips = ["10.0.0.0/24", "fd00:6b65:7374::/64"]
tun_name = "ktun0"
brutal_mbps = 50
'''
    (tmp / 'server.toml').write_text(common + f'''listen = "{OUTER}:58321"
server_seed_hex = "{keys['server_seed_hex']}"
tun_ip = "10.0.0.1"
tun_ip6 = "fd00:6b65:7374::1"
auto_route = false
''')
    (tmp / 'client.toml').write_text(common + f'''server = "{OUTER}:58321"
server_ek_b64 = "{keys['server_ek_b64']}"
tun_ip = "10.0.0.2"
tun_ip6 = "fd00:6b65:7374::2"
assign_ip_from_server = true
auto_route = true
''')


def start_tunnel(stack, tmp, tcp):
    logs = [tmp / 'server.log', tmp / 'client.log']
    server = launch(stack, SERVER, logs[0], SRV, '--config', tmp / 'server.toml', '--verbose')
    ready(server, lambda: 'kestreld listening' in logs[0].read_text(), logs[0])
    client = launch(stack, CLIENT, logs[1], CLI, '--config', tmp / 'client.toml', '--no-auto-route', '--verbose')
    ready(client, lambda: 'kestrel connected' in logs[1].read_text(), logs[1])
    if 'dev ktun0' not in run(CLIENT, 'ip', 'route', 'get', INNER) or 'dev vc' not in run(CLIENT, 'ip', 'route', 'get', OUTER):
        raise RuntimeError('unexpected tunnel or outer route')
    run(CLIENT, 'ping', '-n', '-c', '3', '-i', '0.05', '-W', '1', INNER)
    if tcp:
        run(CLIENT, 'nft', '-f', '-', input='''table inet bench {
 chain out { type filter hook output priority 0; policy accept; udp dport 58321 counter drop; }
}''')
        stack.callback(run, CLIENT, 'nft', 'delete', 'table', 'inet', 'bench')
        run(CLIENT, 'ping', '-n', '-c', '6', '-i', '0.25', '-W', '1', INNER)
        ready(client, lambda: 'UDP_ACTIVE -> TCP_FALLBACK' in logs[1].read_text(), logs[1])
    # Count only packets emitted on the outer link during measurement.
    run(SERVER, 'nft', '-f', '-', input='''table inet bench {
 chain out { type filter hook output priority 0; policy accept;
  oifname "vs" udp sport 58321 counter
  oifname "vs" tcp sport 58321 counter
 }
}''')
    stack.callback(run, SERVER, 'nft', 'delete', 'table', 'inet', 'bench')
    return [server, client], logs


def endpoint_cpu(processes):
    ticks = sum(sum(map(int, Path(f'/proc/{p.pid}/stat').read_text().split()[13:15])) for p in processes)
    return ticks / os.sysconf('SC_CLK_TCK')


def percentile(values, quantile):
    return sorted(values)[math.ceil(len(values) * quantile) - 1]


def measure(tmp, case, loss, duration):
    direct, tcp = case == 'direct', case == 'tcp'
    dest = OUTER if direct else INNER
    with ExitStack() as stack:
        procs, logs = ([], []) if direct else start_tunnel(stack, tmp, tcp)
        run(SERVER, 'tc', 'qdisc', 'replace', 'dev', 'vs', 'root', 'netem', 'limit', '10000', 'delay', '20ms', 'loss', f'{loss}%')
        stack.callback(run, SERVER, 'tc', 'qdisc', 'del', 'dev', 'vs', 'root')
        server_log = tmp / 'iperf.log'
        server = launch(stack, SERVER, server_log, 'iperf3', '-s', '-1', '-B', dest)
        ready(server, lambda: ':5201' in run(SERVER, 'ss', '-lntH'), server_log)
        ping_log = tmp / 'ping.log'
        before, start = endpoint_cpu(procs), time.monotonic()
        flow = launch(stack, CLIENT, tmp / 'stream.json', 'iperf3', '-c', dest, '-R', '-J', '-t', str(duration), '--connect-timeout', '10000')
        # Start RTT sampling once the separate iperf3 data connection is active.
        ready(flow, lambda: len(run(CLIENT, 'ss', '-ntH', 'state', 'established', 'dport', '=', ':5201').splitlines()) >= 2, tmp / 'stream.json')
        ping = launch(stack, CLIENT, ping_log, 'ping', '-n', '-i', '0.05', '-w', str(duration), dest)
        if flow.wait(timeout=duration + 35) or server.wait(timeout=10):
            raise RuntimeError((tmp / 'stream.json').read_text()[-1200:] + server_log.read_text()[-500:])
        elapsed = time.monotonic() - start
        cpu = 100 * (endpoint_cpu(procs) - before) / elapsed
        if ping.wait(timeout=duration + 2):
            raise RuntimeError('no ping replies')
        rtts = [float(t) for t in re.findall(r'time=([0-9.]+) ms', ping_log.read_text())]
        iperf = json.loads((tmp / 'stream.json').read_text())
        end = iperf['end']
        bps = end['sum_received']['bits_per_second']
        if not rtts or bps <= 0 or end['sum_sent']['seconds'] < duration * 0.9:
            raise RuntimeError(f'incomplete measurement: {len(rtts)} samples, {end}')
        measured = dict(path=case, loss_pct=loss, bits_per_second=bps, retransmits=end['sum_sent']['retransmits'],
                        p50_ms=percentile(rtts, .50), p95_ms=percentile(rtts, .95), samples=len(rtts),
                        iperf_cpu_pct=sum(end['cpu_utilization_percent'][side + '_total'] for side in ('host', 'remote')),
                        kestrel_cpu_pct=cpu, elapsed_s=elapsed, fec_recovered=None)
        if procs:
            rules = run(SERVER, 'nft', 'list', 'table', 'inet', 'bench')
            udp_count, tcp_count = map(int, re.findall(r'counter packets (\d+)', rules))
            if (tcp and (not tcp_count or udp_count)) or (not tcp and (not udp_count or tcp_count)):
                queues = run(SERVER, 'tc', '-s', 'qdisc', 'show', 'dev', 'vs') + run(CLIENT, 'cat', '/proc/net/snmp')
                raise RuntimeError(f'transport mismatch for {case}\n{rules}\n{queues}\n{logs[1].read_text()[-1000:]}')
            for proc in reversed(procs):
                stop(proc)
                if proc.returncode:
                    raise RuntimeError(f'tunnel process exit {proc.returncode}')
            events = re.findall(r'switching state (.+)', logs[1].read_text())
            if events != (['UDP_ACTIVE -> TCP_FALLBACK'] if tcp else []) or 'reconnected' in logs[1].read_text():
                raise RuntimeError(f'unexpected transition for {case}: {events}')
            counts = [int(re.search(r'fec_recovered_total=(\d+)', log.read_text())[1]) for log in logs]
            measured.update(outer_udp=udp_count, outer_tcp=tcp_count, fec_recovered=None if tcp else sum(counts), events=events)
        measured['cpu_pct'] = measured['iperf_cpu_pct'] + cpu
        return measured, dict(iperf=iperf, ping_ms=rtts, netem=run(SERVER, 'tc', '-s', 'qdisc', 'show', 'dev', 'vs'))


def main(out, duration, repeats):
    if duration < 1 or repeats < 1:
        raise ValueError('duration and runs must be positive')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    cpuinfo = Path('/proc/cpuinfo').read_text().split('\n\n')[0]
    report = dict(duration_s=duration, runs=repeats, kernel=platform.release(), arch=platform.machine(),
                  iperf=run(None, 'iperf3', '--version').splitlines()[0], cpuinfo=cpuinfo,
                  sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (CLI, SRV)}, scenarios=[], raw=[])
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        tmp = Path(directory)
        setup(stack, tmp)
        for case, loss in CASES:
            runs = []
            for i in range(repeats):
                sample, raw = measure(tmp, case, loss, duration)
                print(f'{case} loss={loss}% run={i+1}: {sample}', flush=True)
                runs.append(sample)
                report['raw'].append(raw)
            med = {k: statistics.median(s[k] for s in runs) for k in ('bits_per_second', 'p50_ms', 'p95_ms', 'cpu_pct')}
            med['fec_recovered'] = statistics.median(s['fec_recovered'] for s in runs) if case.startswith('udp') else None
            report['scenarios'].append(dict(path=case, loss_pct=loss, median=med, runs=runs))
    out.write_text(json.dumps(report, indent=2) + '\n')
    print(f'wrote {out}')


if __name__ == '__main__':
    main(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]))
