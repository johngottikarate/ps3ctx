# SPDX-License-Identifier: GPL-2.0-only
"""Read PPU registers through the localhost RPCS3 GDB stub."""

import ipaddress
import re
import socket

COMMAND = re.compile(r'(?:qSupported|\?|qfThreadInfo|qsThreadInfo|qC|Hg[0-9a-f]+|g|p[0-9a-f]+|m[0-9a-f]+,[0-9a-f]+)')
DEFAULT = '127.0.0.1:2345'


def checksum(data):
    return f'{sum(data) & 255:02x}'.encode('ascii')


class Client:
    def __init__(self, sock, stream):
        self.sock, self.stream = sock, stream

    def read(self, size):
        value = self.stream.read(size)
        if len(value) != size:
            raise ValueError('GDB stub disconnected')
        return value

    def send(self, command):
        if not COMMAND.fullmatch(command):
            raise ValueError('GDB command is outside the read-only allow-list')
        data = command.encode('ascii')
        self.sock.sendall(b'$' + data + b'#' + checksum(data))
        if self.read(1) != b'+' or self.read(1) != b'$':
            raise ValueError('Unexpected GDB reply framing')
        reply = bytearray()
        while (byte := self.read(1)) != b'#':
            reply.extend(byte)
            if len(reply) > 65536:
                raise ValueError('GDB reply exceeds packet limit')
        if self.read(2) != checksum(reply):
            self.sock.sendall(b'-')
            raise ValueError('GDB reply checksum mismatch')
        self.sock.sendall(b'+')
        return reply.decode('ascii')

    def registers(self):
        self.send('qSupported')
        reply = self.send('qfThreadInfo')
        if reply == 'l' or reply == 'ml':
            return {}
        ids = []
        for _ in range(128):
            if not reply.startswith('m'):
                raise ValueError('Invalid GDB thread list')
            ids.extend(int(i, 16) for i in reply[1:].removesuffix('l').split(','))
            if reply.endswith('l'):
                break
            reply = self.send('qsThreadInfo')
            if reply == 'l':
                break
        else:
            raise ValueError('GDB thread list did not terminate')
        result = {}
        for tid in dict.fromkeys(ids):
            if self.send(f'Hg{tid:x}') != 'OK':
                continue
            reg = {}
            for name, number in [('r1', 1), ('r2', 2), ('cia', 64), ('lr', 67)]:
                raw = self.send(f'p{number:x}')
                if re.fullmatch(r'[a-fA-F0-9]{8}|[a-fA-F0-9]{16}', raw):
                    reg[name] = int(raw, 16)
            result[hex(tid)] = reg
        return result


def capture(endpoint):
    host, port = endpoint.rsplit(':', 1)
    host = host.strip('[]')
    if host == 'localhost':
        host = '127.0.0.1'
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError('RPCS3 GDB snapshots require a loopback address')
    with socket.create_connection((host, int(port)), timeout=3) as sock, sock.makefile('rb') as stream:
        return Client(sock, stream).registers()
