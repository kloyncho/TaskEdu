from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import secrets

STATUSES = ('Нова', 'У роботі', 'Виконано')


def hash_secret(value):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', value.encode(), bytes.fromhex(salt), 120000)
    return salt + ':' + digest.hex()


def verify_secret(value, stored):
    salt, expected = stored.split(':')
    actual = hashlib.pbkdf2_hmac('sha256', value.encode(), bytes.fromhex(salt), 120000)
    return hmac.compare_digest(actual.hex(), expected)


@dataclass
class User:
    id: int
    name: str
    email: str
    password_hash: str

    def login(self, password):
        return verify_secret(password, self.password_hash)

    def logout(self, sessions, token):
        sessions.pop(token, None)


@dataclass
class Student(User):
    group_name: str

    def create_project(self, db, title, deadline):
        with db:
            p = db.execute('INSERT INTO projects(title, deadline, owner_id) VALUES(?,?,?)', (title, deadline, self.id)).lastrowid
            Project(p, title, deadline).add_member(db, self.id)
        return p

    def create_task(self, db, project_id, title, due_date, assignee):
        with db:
            task = db.execute('INSERT INTO tasks(project_id,title,status,due_date,assignee_id) VALUES(?,?,?,?,?)', (project_id, title, STATUSES[0], due_date, assignee)).lastrowid
            TaskHistory.record_change(db, task, 'Задачу створено')
        return task


@dataclass
class Teacher(User):
    department: str

    def view_dashboard(self, db, project):
        return project.calculate_progress(db)


@dataclass
class Project:
    id: int
    title: str
    deadline: str

    def add_member(self, db, student_id):
        db.execute('INSERT OR IGNORE INTO members VALUES(?,?)', (self.id, student_id))

    def calculate_progress(self, db):
        counts = db.execute('SELECT COUNT(*) total, SUM(status = ?) done FROM tasks WHERE project_id=?', ('Виконано', self.id)).fetchone()
        if counts['total'] == 0:
            return 0
        return round((counts['done'] or 0) / counts['total'] * 100)


@dataclass
class Task:
    id: int
    title: str
    status: str
    due_date: str

    def change_status(self, db, new_status):
        if new_status not in STATUSES:
            raise ValueError('Некоректний статус')
        if self.status == new_status:
            return
        with db:
            db.execute('UPDATE tasks SET status=? WHERE id=?', (new_status, self.id))
            TaskHistory.record_change(db, self.id, f'{self.status} → {new_status}')
        self.status = new_status

    def assign_to(self, db, student_id):
        db.execute('UPDATE tasks SET assignee_id=? WHERE id=?', (student_id, self.id))


@dataclass
class TaskHistory:
    id: int
    change_date: str
    description: str

    @staticmethod
    def record_change(db, task_id, description):
        db.execute('INSERT INTO history(task_id, change_date, description) VALUES(?,?,?)', (task_id, datetime.now(timezone.utc).isoformat(timespec='seconds'), description))
