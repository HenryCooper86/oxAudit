def find(cursor, name, only_active):
    sql = "SELECT * FROM users WHERE name = '%s'" % name
    if only_active:
        sql += " AND active = 1"
    cursor.execute(sql)
    return cursor.fetchall()
