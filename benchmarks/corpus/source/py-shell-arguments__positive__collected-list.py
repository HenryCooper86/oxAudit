import subprocess


def archive(name):
    command = ["sh", "-c"]
    command.append(f"tar czf backup.tgz {name}")
    return subprocess.run(command, check=True)
