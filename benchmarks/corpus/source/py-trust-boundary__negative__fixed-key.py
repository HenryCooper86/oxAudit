from flask import request, session


def remember():
    session["theme"] = request.form["theme"]
