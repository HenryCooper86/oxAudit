def find(document, name):
    query = "//user[@name=$name]"
    return document.xpath(query, name=name)
