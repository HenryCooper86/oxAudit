import os
from pathlib import Path

from flask import request
from werkzeug.utils import secure_filename

ROOT = Path("/srv/reports")


def reduced():
    path = os.path.join(ROOT, secure_filename(request.args["name"]))
    return open(path, "rb")


def checked():
    path = (ROOT / request.args["name"]).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("outside the reports directory")
    return open(path, "rb")


def refused():
    name = request.args["name"]
    if ".." in name:
        raise ValueError("outside the reports directory")
    path = f"/srv/reports/{name}"
    return open(path, "rb")


def supplied(path):
    return open(path, "rb")
