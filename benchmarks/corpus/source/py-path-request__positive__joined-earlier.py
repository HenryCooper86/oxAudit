import os

from flask import request


def download():
    path = os.path.join("/srv/reports", request.args["name"])
    with open(path, "rb") as report:
        return report.read()
