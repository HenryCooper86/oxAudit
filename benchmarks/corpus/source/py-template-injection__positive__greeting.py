from flask import render_template_string, request


def greet():
    return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")
