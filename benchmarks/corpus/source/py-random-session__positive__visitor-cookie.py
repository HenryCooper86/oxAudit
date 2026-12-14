import random


def start(response):
    value = str(random.getrandbits(64))
    response.set_cookie("visitor", value)
    return response
