from flask import render_template_string, request


def greet():
    return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args["name"])
