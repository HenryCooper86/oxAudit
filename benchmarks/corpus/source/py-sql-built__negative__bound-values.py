from sqlalchemy import select

TABLE = "users"


def by_ids(cursor, ids):
    marks = ",".join("?" * len(ids))
    query = f"SELECT * FROM {TABLE} WHERE id IN ({marks})"
    cursor.execute(query, ids)


def by_name(session, name, limit):
    statement = select(User).where(User.name == name)
    if limit:
        statement = statement.limit(limit)
    return session.execute(statement)
