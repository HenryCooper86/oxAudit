import random


def start(response):
    value = str(random.SystemRandom().getrandbits(64))
    response.set_cookie("visitor", value)
    return response


def shuffle_position():
    position = random.randint(0, 10)
    return position
