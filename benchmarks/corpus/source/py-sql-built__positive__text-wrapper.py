from sqlalchemy import text


def find(session, name):
    return session.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))
