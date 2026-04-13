import sqlite3
from contextlib import contextmanager
from typing import Generator

DATABASE_URL = "todos.db"

def get_db_connection():
    
    conn = sqlite3.connect(DATABASE_URL)
    conn.row_factory = sqlite3.Row  
    return conn

@contextmanager
def get_db() -> Generator[sqlite3.Connection, None, None]:
    
    conn = get_db_connection()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()