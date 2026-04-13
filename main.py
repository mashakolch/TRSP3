from fastapi import FastAPI, HTTPException, status
from database import get_db
from models import UserCreate, TodoCreate, TodoUpdate, TodoResponse
from typing import List
import sqlite3

app = FastAPI(title="Todo API with SQLite")


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(user: UserCreate):
   
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Проверяем, существует ли пользователь
        cursor.execute("SELECT id FROM users WHERE username = ?", (user.username,))
        if cursor.fetchone():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists"
            )
        
        # Вставляем нового пользователя
        try:
            cursor.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (user.username, user.password)
            )
            user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Username already exists"
            )
    
    return {"message": "User registered successfully!", "user_id": user_id}



@app.post("/todos", response_model=TodoResponse, status_code=status.HTTP_201_CREATED)
def create_todo(todo: TodoCreate, user_id: int = 1):
    
    with get_db() as conn:
        cursor = conn.cursor()
        
        cursor.execute(
            """
            INSERT INTO todos (title, description, completed, user_id)
            VALUES (?, ?, ?, ?)
            """,
            (todo.title, todo.description, False, user_id)
        )
        
        todo_id = cursor.lastrowid
       
        cursor.execute(
            """
            SELECT id, title, description, completed, user_id, created_at
            FROM todos WHERE id = ?
            """,
            (todo_id,)
        )
        row = cursor.fetchone()
        
        return TodoResponse(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
            user_id=row["user_id"],
            created_at=row["created_at"]
        )

@app.get("/todos", response_model=List[TodoResponse])
def list_todos(user_id: int = 1, skip: int = 0, limit: int = 100):
    
    with get_db() as conn:
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT id, title, description, completed, user_id, created_at
            FROM todos
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (user_id, limit, skip)
        )
        
        rows = cursor.fetchall()
        
        return [
            TodoResponse(
                id=row["id"],
                title=row["title"],
                description=row["description"],
                completed=bool(row["completed"]),
                user_id=row["user_id"],
                created_at=row["created_at"]
            )
            for row in rows
        ]

@app.get("/todos/{todo_id}", response_model=TodoResponse)
def get_todo(todo_id: int, user_id: int = 1):
   
    with get_db() as conn:
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT id, title, description, completed, user_id, created_at
            FROM todos
            WHERE id = ? AND user_id = ?
            """,
            (todo_id, user_id)
        )
        
        row = cursor.fetchone()
        
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Todo with id {todo_id} not found"
            )
        
        return TodoResponse(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
            user_id=row["user_id"],
            created_at=row["created_at"]
        )

@app.put("/todos/{todo_id}", response_model=TodoResponse)
def update_todo(todo_id: int, todo_update: TodoUpdate, user_id: int = 1):
    
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Проверяем существование
        cursor.execute(
            "SELECT id FROM todos WHERE id = ? AND user_id = ?",
            (todo_id, user_id)
        )
        if not cursor.fetchone():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Todo with id {todo_id} not found"
            )
        
        # Собираем поля для обновления
        update_fields = []
        update_values = []
        
        if todo_update.title is not None:
            update_fields.append("title = ?")
            update_values.append(todo_update.title)
        
        if todo_update.description is not None:
            update_fields.append("description = ?")
            update_values.append(todo_update.description)
        
        if todo_update.completed is not None:
            update_fields.append("completed = ?")
            update_values.append(1 if todo_update.completed else 0)
        
        if not update_fields:
            # Если нет полей для обновления, просто возвращаем текущий
            return get_todo(todo_id, user_id)
        
        # Выполняем обновление
        update_values.append(todo_id)
        update_values.append(user_id)
        
        query = f"""
            UPDATE todos
            SET {', '.join(update_fields)}
            WHERE id = ? AND user_id = ?
        """
        cursor.execute(query, update_values)
     
        cursor.execute(
            """
            SELECT id, title, description, completed, user_id, created_at
            FROM todos WHERE id = ?
            """,
            (todo_id,)
        )
        row = cursor.fetchone()
        
        return TodoResponse(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            completed=bool(row["completed"]),
            user_id=row["user_id"],
            created_at=row["created_at"]
        )

@app.delete("/todos/{todo_id}", status_code=status.HTTP_200_OK)
def delete_todo(todo_id: int, user_id: int = 1):
    
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Проверяем существование
        cursor.execute(
            "SELECT id FROM todos WHERE id = ? AND user_id = ?",
            (todo_id, user_id)
        )
        if not cursor.fetchone():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Todo with id {todo_id} not found"
            )
        
        # Удаляем
        cursor.execute(
            "DELETE FROM todos WHERE id = ? AND user_id = ?",
            (todo_id, user_id)
        )
    
    return {"message": f"Todo with id {todo_id} deleted successfully"}


@app.get("/todos/stats")
def get_todo_stats(user_id: int = 1):
   
    with get_db() as conn:
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT 
                COUNT(*) as total,
                SUM(CASE WHEN completed = 1 THEN 1 ELSE 0 END) as completed,
                SUM(CASE WHEN completed = 0 THEN 1 ELSE 0 END) as pending
            FROM todos
            WHERE user_id = ?
            """,
            (user_id,)
        )
        
        row = cursor.fetchone()
        
        return {
            "total": row["total"] or 0,
            "completed": row["completed"] or 0,
            "pending": row["pending"] or 0
        }

@app.get("/health")
def health_check():
    return {"status": "ok", "message": "Todo API is running"}