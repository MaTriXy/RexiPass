# Copyright 2026 Yossi Elkrief (MaTriXy)
# SPDX-License-Identifier: Apache-2.0
"""Shows a prompt the way a real program would, reads one answer, and reports a hash of it.

usage: prompt.py MODE KEY
  MODE  hidden  - getpass(): canonical, echo off (sudo, ssh, psql...)
        retry   - like hidden, but rejects the first answer and asks again, as ssh and sudo do
        visible - input(): canonical, echo on (username and one-time-code prompts)
        raw     - raw tty, as a local ssh client leaves it while the far side prompts
"""
import getpass, hashlib, os, select, sys, termios, tty

PROMPTS = {
    "ssh": "deploy@prod-db.example.com's password: ",
    "sudo-linux": "[sudo] password for deploy: ",
    "plain": "Password: ",
    "psql": "Password for user app_rw: ",
    "otp": "Verification code: ",
    "gituser": "Username for 'https://github.com': ",
    "shellish": "deploy@prod-db:~$ ",
    "lookalike": "deploy@prod-db.attacker.example's password: ",
}

def report(answer, label="GOT"):
    digest = hashlib.sha256(answer.encode()).hexdigest()[:16]
    print("%s len=%d sha=%s" % (label, len(answer), digest))

mode, key = sys.argv[1], sys.argv[2]
prompt = PROMPTS[key]
if mode == "hidden":
    report(getpass.getpass(prompt))
elif mode == "retry":
    report(getpass.getpass(prompt), "FIRST")
    print("Permission denied, please try again.")
    report(getpass.getpass(prompt))
elif mode == "visible":
    report(input(prompt))
elif mode == "raw":
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    sys.stdout.write(prompt)
    sys.stdout.flush()
    tty.setraw(fd)
    buf = b""
    try:
        while True:
            ready, _, _ = select.select([fd], [], [], 20)
            if not ready:
                break
            ch = os.read(fd, 1)
            if ch in (b"\r", b"\n", b"\x03"):
                break
            buf += ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    print()
    report(buf.decode())
