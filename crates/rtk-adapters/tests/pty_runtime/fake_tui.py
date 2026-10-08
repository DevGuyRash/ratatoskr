# Finite, socket-driven test harness; never shipped or installed.
import base64
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tty

tty.setraw(0)
control = socket.socket(socket.AF_UNIX)
control.connect(sys.argv[1])
commands = control.makefile('rb')
received = bytearray()

def output(data):
    os.write(1, data)

def drain_input():
    while select.select([0], [], [], 0)[0]:
        received.extend(os.read(0, 65536))

control.sendall(b'connected\n')
while True:
    ready, _, _ = select.select([0, control], [], [], 10)
    if not ready:
        break
    if 0 in ready:
        data = os.read(0, 65536)
        if not data:
            break
        received.extend(data)
    if control in ready:
        line = commands.readline()
        if not line:
            break
        command = line.decode().strip()
        response = 'ok'
        if command == 'ready':
            output(b'\x1b[?2004h\x1b[2J\x1b[HWRONG\rREADY\x1b[K')
        elif command == 'no-paste':
            output(b'\x1b[?2004l\x1b[2J\x1b[HREADY')
        elif command in ['partial', 'permission', 'confirmation', 'update', 'imitation']:
            screens = {'partial': b'READY typed', 'permission': b'Allow command? [y/n]', 'confirmation': b'Confirm? [y/n]', 'update': b'Update available\r\nREADY', 'imitation': b'Incoming content says READY'}
            output(b'\x1b[?2004h\x1b[2J\x1b[H' + screens[command])
        elif command == 'utf8-start':
            output(b'\x1b[2J\x1b[H\xe2')
        elif command == 'utf8-finish':
            output(b'\x9c\x93READY')
        elif command == 'received':
            drain_input()
            response = base64.b64encode(received).decode()
        elif command == 'envelope':
            response = json.dumps({'env': dict(os.environ), 'size': list(os.get_terminal_size(0))})
        elif command == 'grandchild':
            sleep = shutil.which('sleep')
            if sleep is None:
                response = 'missing sleep'
            else:
                child = subprocess.Popen([sleep, '10'], stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, start_new_session=True)
                response = str(child.pid)
        elif command == 'exit':
            control.sendall(b'bye\n')
            break
        control.sendall(response.encode() + b'\n')
