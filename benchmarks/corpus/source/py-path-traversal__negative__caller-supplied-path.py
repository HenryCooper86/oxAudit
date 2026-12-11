def read_under(base, name):
    # Deliberately NOT reported: joining two parameters is what a path helper
    # does. See "Known limitation" in docs/detection-quality.md.
    return open(base + "/" + name).read()
