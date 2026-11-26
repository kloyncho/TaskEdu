import io
import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode
from app import App
from storage import connect, get_user, get_project


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, '', ''

    def request(self, path='/', data=None):
        if data is not None:
            data = dict(data)
            data.setdefault('csrf', self.csrf)
        body = urlencode(data or {}).encode()
        env = {'PATH_INFO':path,'REQUEST_METHOD':'POST' if data is not None else 'GET','HTTP_COOKIE':self.cookie,'CONTENT_LENGTH':str(len(body)),'wsgi.input':io.BytesIO(body)}
        response = []
        def start(status, headers): response.extend([status,dict(headers)])
        html = b''.join(self.app(env,start)).decode()
        if 'Set-Cookie' in response[1]: self.cookie = response[1]['Set-Cookie'].split(';')[0]
        m = re.search(r'name="csrf" value="([^"]+)"',html)
        if m: self.csrf = m.group(1)
        return response[0], response[1], html

    def login(self,email='student@taskedu.local',password='DemoPass123'):
        self.request('/login')
        result = self.request('/login',{'email':email,'password':password})
        if result[0].startswith('303'): self.request('/')
        return result


class TaskEduTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)/'test.db'
        self.app = App(self.path)
        self.client = Client(self.app)
        self.db = connect(self.path)
        self.student = get_user(self.db,1)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def project(self): return self.student.create_project(self.db,'Навчальний сайт','2026-12-20')

    def test_empty_progress(self):
        p = get_project(self.db,self.project())
        self.assertEqual(p.calculate_progress(self.db),0)

    def test_login_and_logout(self):
        self.assertTrue(self.client.login()[0].startswith('303'))
        self.assertIn('Мої проєкти',self.client.request('/')[2])
        self.assertTrue(self.client.request('/logout',{})[0].startswith('303'))
        self.assertIn('Вхід у TaskEdu',self.client.request('/')[2])

    def test_wrong_password(self):
        self.assertTrue(self.client.login(password='incorrect')[0].startswith('400'))

    def test_create_project_and_persistence(self):
        self.client.login()
        self.assertTrue(self.client.request('/projects',{'title':'Сайт','deadline':'2026-12-20'})[0].startswith('303'))
        self.assertIn('Сайт',self.client.request('/')[2])
        other = connect(self.path)
        self.assertEqual(other.execute('SELECT COUNT(*) FROM projects').fetchone()[0],1)
        other.close()

    def test_member_duplicate(self):
        p = get_project(self.db,self.project())
        with self.db:
            p.add_member(self.db,2); p.add_member(self.db,2)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM members WHERE project_id=?',(p.id,)).fetchone()[0],2)

    def test_task_status_history_and_progress(self):
        p = self.project()
        self.client.login()
        self.assertTrue(self.client.request('/tasks',{'project_id':p,'title':'Дизайн','due_date':'2026-12-10','assignee':1})[0].startswith('303'))
        self.client.request(f'/project/{p}')
        self.assertTrue(self.client.request('/status',{'project_id':p,'task_id':1,'status':'Виконано'})[0].startswith('303'))
        self.assertEqual(get_project(self.db,p).calculate_progress(self.db),100)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM history').fetchone()[0],2)

    def test_teacher_read_only(self):
        p = self.project()
        self.client.login('teacher@taskedu.local')
        self.assertIn('ЛИШЕ ПЕРЕГЛЯД',self.client.request(f'/project/{p}')[2])
        self.assertTrue(self.client.request('/projects',{'title':'X','deadline':'2026-12-20'})[0].startswith('403'))

    def test_nonmember_denied(self):
        p = self.project()
        self.client.login('member@taskedu.local')
        self.assertTrue(self.client.request(f'/project/{p}')[0].startswith('403'))
        self.assertTrue(self.client.request('/members',{'project_id':p,'email':'member@taskedu.local'})[0].startswith('403'))

    def test_unauthenticated_denied(self):
        p = self.project()
        self.assertIn('Вхід у TaskEdu',self.client.request(f'/project/{p}')[2])
        self.assertTrue(self.client.request('/projects',{'title':'X','deadline':'2026-12-20'})[0].startswith('303'))

    def test_invalid_due_date(self):
        p = self.project(); self.client.login()
        self.assertTrue(self.client.request('/tasks',{'project_id':p,'title':'X','due_date':'2027-01-01','assignee':1})[0].startswith('400'))

    def test_invalid_assignee(self):
        p = self.project(); self.client.login()
        self.assertTrue(self.client.request('/tasks',{'project_id':p,'title':'X','due_date':'2026-12-10','assignee':2})[0].startswith('400'))

    def test_csrf(self):
        self.client.login()
        self.assertTrue(self.client.request('/projects',{'csrf':'bad','title':'X','deadline':'2026-12-20'})[0].startswith('403'))

    def test_password_recovery_once(self):
        self.client.request('/restore')
        data = {'email':'student@taskedu.local','code':'STUDENT-DEMO-2026','password':'NewPass123'}
        self.assertTrue(self.client.request('/restore',data)[0].startswith('303'))
        self.client.request('/restore')
        self.assertTrue(self.client.request('/restore',data)[0].startswith('400'))
        self.assertTrue(self.client.login(password='NewPass123')[0].startswith('303'))

    def test_xss_escaped(self):
        p = self.student.create_project(self.db,'<script>alert(1)</script>','2026-12-20')
        self.client.login()
        html = self.client.request(f'/project/{p}')[2]
        self.assertIn('&lt;script&gt;',html)
        self.assertNotIn('<script>alert(1)</script>',html)


if __name__ == '__main__': unittest.main()
