import xml.etree.ElementTree as ET


def load(path):
    # Python's own parsers do not fetch external entities unless told to.
    return ET.parse(path)
