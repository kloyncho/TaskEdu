"""Execute real WSGI requests, render actual responses in Chromium without network."""
import os, sys, tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root),str(root/'tests')]
from app import App
from test_taskedu import Client
with tempfile.TemporaryDirectory() as tmp:
    app=App(Path(tmp)/'demo.db')
    student=Client(app)
    assert student.login()[0].startswith('303')
    status,headers,_=student.request('/projects',{'title':'Навчальний вебсайт','deadline':'2026-12-20'})
    assert status.startswith('303')
    path=headers['Location']; p=int(path.rsplit('/',1)[1])
    assert '0%' in student.request(path)[2]
    assert student.request('/members',{'project_id':p,'email':'member@taskedu.local'})[0].startswith('303')
    for i,(title,who,status) in enumerate([('Макет інтерфейсу',2,'Виконано'),('Модуль авторизації',1,'Виконано'),('Тестування API',1,'У роботі'),('Документація',2,'Нова')],1):
        assert student.request('/tasks',{'project_id':p,'title':title,'due_date':'2026-12-15','assignee':who})[0].startswith('303')
        assert student.request('/status',{'project_id':p,'task_id':i,'status':status})[0].startswith('303')
    student_html=student.request(path)[2]
    teacher=Client(app); assert teacher.login('teacher@taskedu.local')[0].startswith('303')
    teacher_html=teacher.request(path)[2]
    assert '50%' in student_html and '50%' in teacher_html and 'action="/tasks"' not in teacher_html
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox'])
        page=browser.new_page(viewport={'width':1280,'height':950},device_scale_factor=1)
        for name,html in [('student',student_html),('teacher',teacher_html)]:
            page.set_content(html)
            page.screenshot(path=str(root/'evidence'/f'{name}.png'),full_page=True)
        browser.close()
    print('WSGI demo PASS: project, member, 4 tasks, 2 completed, 50% progress; teacher read-only. Actual HTML rendered in Chromium (offline).')
