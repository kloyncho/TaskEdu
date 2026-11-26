from wsgiref.simple_server import make_server
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
from html import escape
from datetime import date
from pathlib import Path
import secrets
import hmac
import os
from models import Student, Teacher, Task, STATUSES, verify_secret, hash_secret
from storage import connect, initialize, get_user, get_project

ROOT = Path(__file__).resolve().parent


def e(value):
    return escape(str(value), quote=True)


def is_member(db, project_id, student_id):
    return db.execute(
        "SELECT 1 FROM members WHERE project_id=? AND student_id=?",
        (project_id, student_id),
    ).fetchone() is not None


def field(form, key, limit=120):
    value = form.get(key, '').strip()
    if not value or len(value) > limit:
        raise ValueError('Заповніть поле коректно')
    return value


def valid_date(form, key):
    return date.fromisoformat(field(form, key, 10)).isoformat()


def input_box(label, name, kind='text', extra=''):
    return f'<label>{label}<input name="{name}" type="{kind}" required {extra}></label>'


def form_box(action, csrf, contents, button, klass=''):
    return f'<form class="{klass}" method="post" action="{action}"><input type="hidden" name="csrf" value="{csrf}">{contents}<button>{button}</button></form>'


class App:
    def __init__(self, path):
        self.path = path
        self.sessions = {}
        initialize(path)

    def __call__(self, env, start):
        db = connect(self.path)
        try:
            status, headers, content = self.handle(db, env)
        finally:
            db.close()
        start(status, headers + [('Content-Type', 'text/html; charset=utf-8'), ('Cache-Control','no-store'), ('X-Content-Type-Options','nosniff'), ('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")])
        return [content.encode('utf-8')]

    def handle(self, db, env):
        path = env['PATH_INFO']
        cookie = SimpleCookie(env.get('HTTP_COOKIE', ''))
        token = cookie['sid'].value if 'sid' in cookie else ''
        headers = []
        if token not in self.sessions:
            token = secrets.token_urlsafe(32)
            self.sessions[token] = {'uid': None, 'csrf': secrets.token_hex(24)}
            headers.append(('Set-Cookie', f'sid={token}; Path=/; HttpOnly; SameSite=Strict'))
        sess = self.sessions[token]
        csrf = sess['csrf']
        user = get_user(db, sess['uid']) if sess['uid'] else None

        def page(body, status='200 OK', message=''):
            who = f'<span class="person">{e(user.name)} · {"Студент" if isinstance(user, Student) else "Викладач"}</span>' if user else ''
            logout = form_box('/logout', csrf, '', 'Вийти', 'logout') if user else ''
            nav = f'<a href="/">Мої проєкти</a>{who}{logout}' if user else '<span class="person">Навчальне середовище</span>'
            return status, headers, f'<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TaskEdu</title><style>{(ROOT / "style.css").read_text(encoding="utf-8")}</style><header><a class="logo" href="/"><b>TE</b> TaskEdu</a><nav>{nav}</nav></header><main>{f"<div class=error>{e(message)}</div>" if message else ""}{body}</main><footer>TaskEdu · навчальні проєкти та спільна робота</footer></html>'

        def redirect(url):
            return '303 See Other', headers + [('Location', url)], ''

        def login_page(message=''):
            fields = input_box('Електронна пошта','email','email') + input_box('Пароль','password','password')
            return page('<div class="auth"><p class="eyebrow">НАВЧАЛЬНІ ПРОЄКТИ</p><h1>Вхід у TaskEdu</h1><p>Організуйте команду та задачі в одному просторі.</p>' + form_box('/login',csrf,fields,'Увійти') + '<p><a href="/restore">Забули пароль?</a></p><small>Демонстраційні акаунти — у README.md</small></div>', '400 Bad Request' if message else '200 OK', message)

        def restore_page(message=''):
            fields = input_box('Електронна пошта','email','email') + input_box('Одноразовий код','code') + input_box('Новий пароль (8+ символів)','password','password','minlength="8"')
            return page('<div class="auth"><h1>Відновлення пароля</h1><p>Локальне демо: використайте виданий код.</p>' + form_box('/restore',csrf,fields,'Змінити пароль')+'<a href="/login">До входу</a></div>', '400 Bad Request' if message else '200 OK', message)

        try:
            if env['REQUEST_METHOD'] == 'POST':
                length = int(env.get('CONTENT_LENGTH') or 0)
                if length > 16384:
                    return page('Завеликий запит', '413 Payload Too Large')
                form = {k:v[0] for k,v in parse_qs(env['wsgi.input'].read(length).decode(), max_num_fields=20).items()}
                if not hmac.compare_digest(form.get('csrf',''), csrf):
                    return page('Запит відхилено', '403 Forbidden')
                if path == '/login':
                    r = db.execute('SELECT id FROM users WHERE email=?',(field(form,'email').lower(),)).fetchone()
                    candidate = get_user(db,r['id']) if r else None
                    if not candidate or not candidate.login(field(form,'password')):
                        return login_page('Неправильна пошта або пароль')
                    self.sessions.pop(token)
                    new_token = secrets.token_urlsafe(32)
                    self.sessions[new_token] = {'uid':candidate.id,'csrf':secrets.token_hex(24)}
                    headers = [('Set-Cookie', f'sid={new_token}; Path=/; HttpOnly; SameSite=Strict')]
                    return redirect('/')
                if path == '/restore':
                    r = db.execute('SELECT * FROM users WHERE email=?',(field(form,'email').lower(),)).fetchone()
                    password = field(form,'password')
                    if not r or not r['recovery_hash'] or not verify_secret(field(form,'code'),r['recovery_hash']) or len(password)<8:
                        return restore_page('Некоректний код або пароль')
                    with db:
                        db.execute('UPDATE users SET password_hash=?, recovery_hash=NULL WHERE id=?',(hash_secret(password),r['id']))
                    for key in list(self.sessions):
                        if self.sessions[key]['uid'] == r['id']:
                            self.sessions.pop(key)
                    return redirect('/login')
                if not user:
                    return redirect('/login')
                if path == '/logout':
                    user.logout(self.sessions,token)
                    return redirect('/login')
                if not isinstance(user, Student):
                    return page('Редагування доступне лише студентам', '403 Forbidden')
                if path == '/projects':
                    p = user.create_project(db,field(form,'title'),valid_date(form,'deadline'))
                    return redirect(f'/project/{p}')
                p_id = int(field(form,'project_id'))
                project = get_project(db,p_id)
                if not project or not is_member(db, p_id, user.id):
                    return page('Немає доступу', '403 Forbidden')
                if path == '/members':
                    member = db.execute("SELECT id FROM users WHERE email=? AND role='student'",(field(form,'email').lower(),)).fetchone()
                    if not member:
                        raise ValueError('Студента не знайдено')
                    with db:
                        project.add_member(db,member['id'])
                elif path == '/tasks':
                    due = valid_date(form,'due_date')
                    if due > project.deadline:
                        raise ValueError('Термін задачі пізніше дедлайну проєкту')
                    assignee = int(field(form,'assignee'))
                    if not is_member(db, p_id, assignee):
                        raise ValueError('Виконавець не є учасником проєкту')
                    user.create_task(db,p_id,field(form,'title'),due,assignee)
                elif path == '/status':
                    t = db.execute('SELECT * FROM tasks WHERE id=? AND project_id=?',(int(field(form,'task_id')),p_id)).fetchone()
                    if not t:
                        return page('Задачу не знайдено','404 Not Found')
                    Task(t['id'],t['title'],t['status'],t['due_date']).change_status(db,field(form,'status'))
                else:
                    return page('Сторінку не знайдено','404 Not Found')
                return redirect(f'/project/{p_id}')
            if path == '/restore':
                return restore_page()
            if not user:
                return login_page()
            if path == '/':
                return page(self.project_list(db,user,csrf))
            if path.startswith('/project/'):
                p_id = int(path.rsplit('/',1)[1])
                project = get_project(db,p_id)
                if not project:
                    return page('Проєкт не знайдено','404 Not Found')
                if isinstance(user,Student) and not is_member(db, p_id, user.id):
                    return page('Немає доступу','403 Forbidden')
                return page(self.dashboard(db,user,project,csrf))
            return page('Сторінку не знайдено','404 Not Found')
        except (ValueError, UnicodeError) as exc:
            return page('<a href="/">Повернутися до проєктів</a>', '400 Bad Request', str(exc))

    def project_list(self,db,user,csrf):
        student = isinstance(user,Student)
        rows = db.execute('SELECT p.* FROM projects p JOIN members m ON p.id=m.project_id WHERE m.student_id=? ORDER BY p.id DESC',(user.id,)).fetchall() if student else db.execute('SELECT * FROM projects ORDER BY id DESC').fetchall()
        cards = []
        for row in rows:
            p = get_project(db,row['id'])
            progress = p.calculate_progress(db)
            cards.append(f'<a class="project card" href="/project/{p.id}"><span class="eyebrow">ПРОЄКТ #{p.id:02}</span><h2>{e(p.title)}</h2><p>Дедлайн: {e(p.deadline)}</p><div class="progress"><i style="width:{progress}%"></i></div><strong>{progress}% виконано</strong></a>')
        create = '<section class="card"><h2>Новий проєкт</h2>'+form_box('/projects',csrf,input_box('Назва','title')+input_box('Дедлайн','deadline','date'),'Створити проєкт')+'</section>' if student else ''
        return f'<p class="eyebrow">РОБОЧИЙ ПРОСТІР</p><h1>{"Мої проєкти" if student else "Дашборд викладача"}</h1><p>Керуйте навчальними проєктами та відстежуйте прогрес.</p><div class="grid"><div class="projects">{"".join(cards) or "<p>Проєктів поки немає.</p>"}</div>{create}</div>'

    def dashboard(self,db,user,p,csrf):
        student = isinstance(user,Student)
        progress = p.calculate_progress(db) if student else user.view_dashboard(db,p)
        tasks = db.execute('SELECT t.*,u.name FROM tasks t JOIN users u ON t.assignee_id=u.id WHERE t.project_id=? ORDER BY t.id',(p.id,)).fetchall()
        members = db.execute('SELECT u.id,u.name FROM users u JOIN members m ON u.id=m.student_id WHERE m.project_id=? ORDER BY u.id',(p.id,)).fetchall()
        hidden = f'<input type="hidden" name="project_id" value="{p.id}">'
        table = []
        for t in tasks:
            opts = ''.join(f'<option {"selected" if s==t["status"] else ""}>{s}</option>' for s in STATUSES)
            change = form_box('/status',csrf,hidden+f'<input type="hidden" name="task_id" value="{t["id"]}"><select name="status">{opts}</select>','OK','inline') if student else f'<span class="badge">{e(t["status"])}</span>'
            table.append(f'<tr><td><strong>{e(t["title"])}</strong></td><td>{e(t["name"])}</td><td>{e(t["due_date"])}</td><td>{change}</td></tr>')
        done = sum(t['status']==STATUSES[2] for t in tasks)
        history = db.execute('SELECT h.*,t.title FROM history h JOIN tasks t ON t.id=h.task_id WHERE t.project_id=? ORDER BY h.id DESC LIMIT 8',(p.id,)).fetchall()
        activity = ''.join(f'<div class="activity"><strong>{e(h["title"])}</strong><span>{e(h["description"])}</span></div>' for h in history) or '<p>Історія порожня.</p>'
        forms = ''
        if student:
            opts = ''.join(f'<option value="{m["id"]}">{e(m["name"])}</option>' for m in members)
            forms = '<section class="card"><h2>Нова задача</h2>'+form_box('/tasks',csrf,hidden+input_box('Назва','title')+input_box('Термін','due_date','date',f'max="{e(p.deadline)}"')+f'<label>Виконавець<select name="assignee">{opts}</select></label>','Додати задачу')+'</section><section class="card"><h2>Додати учасника</h2>'+form_box('/members',csrf,hidden+input_box('Email студента','email','email'),'Додати')+'</section>'
        member_list = "".join("<p class=member>" + e(m["name"]) + "</p>" for m in members)
        return f'<a class="back" href="/">← Усі проєкти</a><p class="eyebrow">{"ПРОЄКТ СТУДЕНТА" if student else "ДАШБОРД ВИКЛАДАЧА · ЛИШЕ ПЕРЕГЛЯД"}</p><h1>{e(p.title)}</h1><p>Дедлайн: {e(p.deadline)} · {len(members)} учасники</p><div class="metrics"><div class="card"><small>ПРОГРЕС</small><strong>{progress}%</strong><div class="progress"><i style="width:{progress}%"></i></div></div><div class="card"><small>УСЬОГО ЗАДАЧ</small><strong>{len(tasks)}</strong></div><div class="card"><small>ВИКОНАНО</small><strong>{done}</strong></div></div><div class="grid"><div><section class="card"><h2>Задачі проєкту</h2><table><thead><tr><th>Назва</th><th>Виконавець</th><th>Термін</th><th>Статус</th></tr></thead><tbody>{"".join(table)}</tbody></table></section><section class="card"><h2>Історія змін</h2>{activity}</section></div><aside>{forms}<section class="card"><h2>Учасники</h2>{member_list}</section></aside></div>'


if __name__ == '__main__':
    path = os.environ.get('TASKEDU_DB', str(ROOT / 'taskedu.db'))
    port = int(os.environ.get('PORT', '8000'))
    with make_server('127.0.0.1', port, App(path)) as server:
        print(f'TaskEdu: http://127.0.0.1:{port}', flush=True)
        server.serve_forever()
