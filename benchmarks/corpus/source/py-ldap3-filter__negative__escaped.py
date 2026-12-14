import re

import ldap3
from ldap3.utils.conv import escape_filter_chars


def find(conn, uid):
    conn.search("dc=example,dc=com", f"(uid={escape_filter_chars(uid)})")
    conn.search("dc=example,dc=com", "(objectClass=person)")
    return conn.entries


def matches(pattern, value):
    return re.compile("^a").search(value)
