import os
import subprocess


def run_ping(host: str):
    os.system("ping -c1 " + host)                          # cmd injection: os.system + concat


def read_file(path: str):
    subprocess.call(f"cat /data/{path}", shell=True)       # cmd injection: shell=True + f-string
