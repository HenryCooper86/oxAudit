from flask import Flask, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    page = "<h1>Hello "
    page += request.args.get("name", "stranger")
    page += "</h1>"
    return page


@app.route("/shop/<name>")
def shop(name):
    return f"<h1>{name}</h1>", 200
