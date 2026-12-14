from lxml import etree


def find(document, name):
    return etree.XPath("//user[@name=$name]")(document, name=name)
