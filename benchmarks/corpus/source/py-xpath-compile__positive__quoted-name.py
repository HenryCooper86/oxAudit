from lxml import etree


def find(document, name):
    query = f"//user[@name='{name}']"
    return etree.XPath(query)(document)
