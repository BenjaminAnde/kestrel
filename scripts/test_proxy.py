#!/usr/bin/env python3
"""Local Linux release QA. Run as root after the regular combat harness."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


V4, V6 = '10.0.0.1', 'fd00:6b65:7374::1'
EXTERNAL = '203.0.113.9'  # only configured on the server's loopback
PORT = 42123


def service():
    import socketserver
    import threading

    class Echo(socketserver.StreamRequestHandler):
        def handle(self):
            payload = self.rfile.read()
            self.wfile.write(self.client_address[0].encode() + b'\n' + payload)

    class Udp(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            if self.server.server_address[1] == 53:
                assert self.client_address[0] == '10.0.0.2'
                ipv6 = data[12:].startswith(b'\x03six\x04test\0')
                assert ipv6 or data[12:].startswith(b'\x04echo\x04test\0')
                kind = data[-4:-2]
                answer = socket.inet_pton(socket.AF_INET6, V6) if ipv6 else socket.inet_aton(EXTERNAL)
                present = kind == (b'\0\x1c' if ipv6 else b'\0\x01')
                data = data[:2] + struct.pack('!HHHHH', 0x8180, 1, int(present), 0, 0) + data[12:]
                if present:
                    data += b'\xc0\x0c' + kind + struct.pack('!HIH', 1, 60, len(answer)) + answer
            sock.sendto(data, self.client_address)

    class IPv6(socketserver.ThreadingTCPServer):
        address_family = socket.AF_INET6

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    servers = [socketserver.ThreadingTCPServer(('0.0.0.0', PORT), Echo), IPv6((V6, PORT), Echo),
               socketserver.UDPServer((V4, 53), Udp), socketserver.UDPServer((EXTERNAL, PORT), Udp)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print('echo ready', flush=True)
    signal.pause()


def request(proxy, data, expected, source=None):
    payload = bytes(range(256)) * 512 if source else b''
    with socket.create_connection(('127.0.0.1', proxy), timeout=20) as sock:
        sock.sendall(data + payload)
        sock.shutdown(socket.SHUT_WR)
        received = sock.makefile('rb').read()
        if expected == 'socks':
            assert received[:6] == b'\x05\0\x05\0\0' + (b'\x04' if ':' in source else b'\x01'), received[:30]
            received = received[24 if received[5] == 4 else 12:]
        else:
            assert received.startswith(expected), received[:80]
            received = received[len(expected):]
        assert received == (source.encode() + b'\n' + payload if source else b''), received[:50]


def recv_exact(sock, size, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f'incomplete reply ({len(data)}/{size})')
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError(f'incomplete reply ({len(data)}/{size})')
        data.extend(chunk)
    return bytes(data)


def client_checks():
    assert os.geteuid() != 0
    port = struct.pack('!H', PORT)
    ipv4 = b'\x01' + socket.inet_aton(EXTERNAL) + port
    ipv6 = b'\x04' + socket.inet_pton(socket.AF_INET6, V6) + port
    connect = b'\x05\x02\x02\0\x05\x01\0'
    for target, src in [(ipv4, '10.0.0.2'), (ipv6, 'fd00:6b65:7374::2'), (b'\x03\x09echo.test' + port, '10.0.0.2')]:
        request(1080, connect + target, 'socks', src)
    for addr, src in [(EXTERNAL, '10.0.0.2'), ('six.test', 'fd00:6b65:7374::2'), (f'[{V6}]', 'fd00:6b65:7374::2')]:
        req = f'CONNECT {addr}:{PORT} HTTP/1.1\r\nHost: {addr}:{PORT}\r\n\r\n'.encode()
        request(8080, req, b'HTTP/1.1 200 Connection Established\r\n\r\n', src)
    request(1080, b'\x05\x01\x02', b'\x05\xff')
    request(1080, connect + b'\x01\x7f\0\0\x01' + port, b'\x05\0\x05\x05\0\x01' + bytes(6))
    request(8080, b'GET / HTTP/1.1\r\n\r\n', b'HTTP/1.1 400 Bad Request\r\n\r\n')
    request(8080, b'CONNECT 10.0.0.1:42124 HTTP/1.1\r\n\r\n', b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
    with socket.create_connection(('127.0.0.1', 1080), timeout=5) as ctl, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        ctl.sendall(b'\x05\x01\0\x05\x03\0\x01' + bytes(6))
        reply = recv_exact(ctl, 12, 5)
        assert reply[:10] == b'\x05\0\x05\0\0\x01\x7f\0\0\x01'
        udp.settimeout(3)
        udp.connect(('127.0.0.1', int.from_bytes(reply[-2:], 'big')))
        udp.send(b'\0\0\x01' + ipv4 + b'fragment')
        udp.send(bytes(3) + ipv4 + b'datagram')
        assert udp.recv(256) == bytes(3) + ipv4 + b'datagram'
    print('PASS SOCKS5 + HTTP CONNECT, A/AAAA, half-close, RST, errors, UDP ASSOCIATE', flush=True)


def run(*args, timeout=20):
    return subprocess.run(args, check=True, timeout=timeout, stdout=subprocess.PIPE, text=True).stdout


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def ready(proc, marker):
    deadline = time.monotonic() + 15
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while sel.select(max(0, deadline - time.monotonic())):
            line = proc.stdout.readline()
            if not line:
                break
            if marker.encode() in line:
                return
    raise RuntimeError(f'expected {marker}, exit {proc.poll()}')


def start(stack, ns, marker, *args):
    proc = subprocess.Popen(['ip', 'netns', 'exec', ns, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    stack.callback(stop, proc)
    ready(proc, marker)
    return proc


def write(path, **fields):
    path.write_text(''.join(f'{k} = {json.dumps(v)}\n' for k, v in fields.items()))
    path.chmod(0o600)
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('previous', type=Path, nargs='*', help='directories with previous Wire v4 release binaries')
    args = parser.parse_args()
    os.environ['LC_ALL'] = 'C'
    release = Path(__file__).resolve().parents[1] / 'target/release'
    uid, gid = int(os.environ.get('SUDO_UID') or 65534) or 65534, int(os.environ.get('SUDO_GID') or 65534) or 65534
    drop = ['setpriv', '--reuid', str(uid), '--regid', str(gid), '--clear-groups', '--bounding-set=-all', '--no-new-privs']
    srv, cli = (f'k325-{os.getpid()}-{role}' for role in ['s', 'c'])
    with contextlib.ExitStack() as ns:
        base = Path(ns.enter_context(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        for name in [srv, cli]:
            run('ip', 'netns', 'add', name)
            ns.callback(run, 'ip', 'netns', 'del', name)
            run('ip', '-n', name, 'link', 'set', 'lo', 'up')
        run('ip', '-n', srv, 'link', 'add', 'ks', 'type', 'veth', 'peer', 'name', 'kc', 'netns', cli)
        for name, dev, ip in [(srv, 'ks', 1), (cli, 'kc', 2)]:
            run('ip', '-n', name, 'addr', 'add', f'10.238.1.{ip}/30', 'dev', dev)
            run('ip', '-n', name, 'link', 'set', dev, 'up')
        run('ip', '-n', srv, 'addr', 'add', EXTERNAL + '/32', 'dev', 'lo')
        material = run(release / 'kestrel', '--genkey', '--host', '10.238.1.1')
        keys = dict(line.split(' = ', 1) for line in material.splitlines() if ' = ' in line)
        fields = dict(stealth_psk=keys['server_stealth_psk_hex'], sni='cloudflare.com', fallback_addr='127.0.0.1:1', allowed_ips=['10.0.0.0/24', 'fd00:6b65:7374::/64'])
        server = write(base / 'server.toml', listen='0.0.0.0:58321', tun_name='kserver', tun_ip=V4, tun_ip6=V6, server_seed_hex=keys['server_seed_hex'], **fields)
        fields.update(server='10.238.1.1:58321', server_ek_b64=keys['server_ek_b64'], assign_ip_from_server=True)
        client = write(base / 'tun.toml', tun_name='kclient', tun_ip='10.0.0.2', **fields)
        fields['allowed_ips'].append(EXTERNAL + '/32')
        proxy = write(base / 'proxy.toml', socks5_listen='127.0.0.1:1080', http_connect_listen='127.0.0.1:8080', **fields)
        os.chown(proxy, uid, gid)
        for old in args.previous:
            for c, s in [(old, release), (release, old)]:
                with contextlib.ExitStack() as stack:
                    start(stack, srv, 'listening', s / 'kestreld', '--config', server)
                    start(stack, cli, 'connected to', c / 'kestrel', '--config', client, '--no-auto-route')
                    ping = ['ip', 'netns', 'exec', cli, 'ping', '-n', '-q', '-I', 'kclient', '-i', '0.2', '-W', '1', '-c', '3']
                    run(*ping, V4)
                    for ip in [V4, V6]:
                        assert '3 received' in run(*ping, ip)
                    print(f'PASS {c} -> {s} IPv4 3/3 IPv6 3/3', flush=True)

        def snapshot():
            return [run('ip', 'netns', 'exec', cli, *cmd.split()) for cmd in ['ip -br link', 'ip route', 'ip -6 route', 'nft list ruleset']]

        for s in [release, *args.previous]:
            with contextlib.ExitStack() as stack:
                start(stack, srv, 'listening', s / 'kestreld', '--config', server)
                start(stack, srv, 'echo ready', sys.executable, __file__, 'service')
                before = snapshot()
                p = start(stack, cli, 'connected to', *drop, 'env', f'KESTREL_DNS={V4}', release / 'kestrel', '--config', proxy)
                status = dict(line.split(':', 1) for line in Path(f'/proc/{p.pid}/status').read_text().splitlines())
                assert int(status['Uid'].split()[1]) == uid and int(status['CapEff'], 16) == 0 and int(status['CapBnd'], 16) == 0
                print(f'proxy uid={uid} CapEff=0 CapBnd=0 server={s}', flush=True)
                print(run('ip', 'netns', 'exec', cli, *drop, sys.executable, __file__, 'client', timeout=90), flush=True)
                assert snapshot() == before
                p.send_signal(signal.SIGUSR1)
                ready(p, 'reconnected')
                run('ip', 'netns', 'exec', cli, *drop, sys.executable, __file__, 'reconnected')
                assert snapshot() == before
                stop(p)
                assert p.returncode == 0 and snapshot() == before
                print('PASS reconnect, SIGTERM and unchanged links, routes, nftables', flush=True)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions must be enabled')
    if sys.argv[1:] == ['service']:
        service()
    elif sys.argv[1:] == ['client']:
        client_checks()
    elif sys.argv[1:] == ['reconnected']:
        request(8080, f'CONNECT {EXTERNAL}:{PORT} HTTP/1.1\r\n\r\n'.encode(), b'HTTP/1.1 200 Connection Established\r\n\r\n', '10.0.0.3')
    else:
        main()
