import sqlite3
from models import Student, Teacher, Project, hash_secret

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT CHECK(role IN ('student','teacher')), detail TEXT, recovery_hash TEXT);
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, title TEXT NOT NULL, deadline TEXT NOT NULL, owner_id INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS members(project_id INTEGER REFERENCES projects(id), student_id INTEGER REFERENCES users(id), PRIMARY KEY(project_id,student_id));
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id), title TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('Нова','У роботі','Виконано')), due_date TEXT NOT NULL, assignee_id INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE, change_date TEXT NOT NULL, description TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tasks_project ON tasks(project_id);
CREATE INDEX IF NOT EXISTS history_task ON history(task_id);
'''


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db


def initialize(path):
    db = connect(path)
    db.executescript(SCHEMA)
    if not db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
        with db:
            for name, email, role, detail, code in [
                ('Олексій Коваль', 'student@taskedu.local', 'student', 'ІПЗ-31', 'STUDENT-DEMO-2026'),
                ('Марія Лисенко', 'member@taskedu.local', 'student', 'ІПЗ-31', 'MEMBER-DEMO-2026'),
                ('Ірина Бондар', 'teacher@taskedu.local', 'teacher', 'Кафедра ІТ', 'TEACHER-DEMO-2026')]:
                db.execute('INSERT INTO users(name,email,password_hash,role,detail,recovery_hash) VALUES(?,?,?,?,?,?)', (name,email,hash_secret('DemoPass123'),role,detail,hash_secret(code)))
    db.close()


def get_user(db, user_id):
    r = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if r:
        cls = Student if r['role'] == 'student' else Teacher
        return cls(r['id'], r['name'], r['email'], r['password_hash'], r['detail'])


def get_project(db, project_id):
    r = db.execute('SELECT * FROM projects WHERE id=?', (project_id,)).fetchone()
    return Project(r['id'], r['title'], r['deadline']) if r else None
