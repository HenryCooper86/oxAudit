import shlex
import subprocess


def archive(name):
    subprocess.run(["tar", "czf", "backup.tgz", name], check=True)
    subprocess.run(["sh", "-c", f"ls {shlex.quote(name)} | wc -l"], check=True)
    subprocess.run(["sh", "-c", "ls | wc -l"], check=True)
