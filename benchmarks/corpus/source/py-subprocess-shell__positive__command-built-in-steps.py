import subprocess


def ping(host):
    command = "ping -c 1 "
    command += host
    return subprocess.run(command, shell=True)
