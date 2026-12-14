from flask import request, session


def remember():
    session[request.form["key"]] = request.form["value"]
