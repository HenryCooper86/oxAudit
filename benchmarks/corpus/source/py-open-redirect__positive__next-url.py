from flask import redirect, request


def after_login():
    target = request.args.get("next") or "/"
    return redirect(target)
