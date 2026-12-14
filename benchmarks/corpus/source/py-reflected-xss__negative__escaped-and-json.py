from flask import Flask, jsonify, make_response, render_template, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/hello")
def hello():
    return f"<h1>Hello {escape(request.args.get('name'))}</h1>"


@app.route("/page")
def page():
    return render_template("page.html", name=request.args.get("name"))


@app.route("/echo")
def echo():
    return jsonify(message=request.args.get("message"))


@app.route("/items/<int:item_id>")
def item(item_id):
    return f"<h1>Item {item_id}</h1>"


@app.route("/raw")
def raw():
    return make_response(request.args["text"], 200, {"Content-Type": "text/plain"})


def helper():
    return request.args.get("name")
