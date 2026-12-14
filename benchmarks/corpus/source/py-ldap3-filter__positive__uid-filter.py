import ldap3


def find(conn, uid):
    query = f"(&(objectClass=person)(uid={uid}))"
    conn.search("dc=example,dc=com", query, attributes=["cn"])
    return conn.entries
