#!/usr/bin/env python3
"""OpenSSH askpass recipient. A private, one-use FIFO transports the password."""
import os
import re
import stat
import sys
import time

def main():
    prompt=sys.argv[1] if len(sys.argv)>1 else ""
    # Refuse host-trust confirmation, key passphrases and arbitrary prompts.
    if os.environ.get("SSH_ASKPASS_PROMPT") in ("confirm","none") or not re.search(r"password:\s*$",prompt,re.I):
        return 1
    path=os.environ.get("SERVERHARBOR_ASKPASS_FIFO")
    if not path: return 1
    fd=None; result=bytearray()
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
        info=os.fstat(fd)
        if not stat.S_ISFIFO(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            return 1
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try: part=os.read(fd,4097)
            except BlockingIOError: part=b""
            if part:
                result.extend(part)
                if len(result)>4096: return 1
            elif result:
                # The single, atomic write arrived; the writer closes immediately.
                if any(c in result for c in (10,13,0)): return 1
                sys.stdout.buffer.write(result+b"\n")
                sys.stdout.buffer.flush()
                return 0
            else: time.sleep(.025)
        return 1
    except OSError:
        return 1
    finally:
        if fd is not None: os.close(fd)
        for i in range(len(result)): result[i]=0

if __name__=="__main__": sys.exit(main())
