def find(document, name):
    return document.xpath(f"//user[@name='{name}']")
