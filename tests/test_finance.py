import io, sqlite3, concurrent.futures
import pytest
from PIL import Image
import app as mod

@pytest.fixture
def setup(tmp_path):
    mod.app.config.update(TESTING=True,DATABASE=str(tmp_path/'test.db'))
    mod.init()
    if mod.POSTGRES:
        with mod.app.app_context():
            mod.db().conn.execute("TRUNCATE receipts,uploads,audit,movements,accounts,tokens,attempts,users RESTART IDENTITY CASCADE")
    with mod.app.app_context():
        mod.g.role='Administrador'
        for email,role in [('admin@example.com','Administrador'),('read@example.com','Consulta'),('finance@example.com','Tesouraria')]:
            mod.db().execute('INSERT INTO users(email,role,password,verified) VALUES(?,?,?,1)',(email,role,mod.generate_password_hash('a long test password')))
    return mod.app

def client(app,uid=1):
    c=app.test_client()
    with c.session_transaction() as s: s['uid']=uid;s['csrf']='test'
    return c

def post(c,action,**kw):
    data=dict(csrf='test',description='Teste',category='Doações',amount='1000',date=mod.today(),due=mod.today(),method='Pix',kind='Entrada',key=mod.secrets.token_hex(16))
    data.update(kw)
    return c.post('/operacao/'+action,data=data,follow_redirects=True)

def scalar(app,sql):
    with app.app_context(): return mod.db().execute(sql).fetchone()[0]

def test_acceptance(setup):
    c=client(setup)
    post(c,'opening')
    post(c,'cash',amount='300')
    image=io.BytesIO(); Image.new('RGB',(2,2)).save(image,'PNG'); image.seek(0)
    post(c,'cash',amount='120',kind='Saída',receipts=(image,'teste.png'))
    assert scalar(setup,'SELECT sum(amount) FROM movements')==118000
    post(c,'account',amount='200',kind='Saída'); post(c,'account',amount='400')
    assert scalar(setup,'SELECT sum(amount) FROM movements')==118000
    post(c,'settle',id='1'); assert scalar(setup,'SELECT sum(amount) FROM movements')==98000
    post(c,'settle',id='2'); assert scalar(setup,'SELECT sum(amount) FROM movements')==138000
    post(c,'settle',id='1'); assert scalar(setup,'SELECT count(*) FROM movements WHERE account_id=1')==1
    post(c,'reverse',id='4',notes='Correção')
    assert scalar(setup,'SELECT sum(amount) FROM movements')==158000
    assert scalar(setup,'SELECT status FROM accounts WHERE id=1')=='Em aberto'
    post(c,'reverse',id='4',notes='Correção'); assert scalar(setup,'SELECT sum(amount) FROM movements')==158000
    for path in ['/','/caixa','/pagar','/receber','/extrato','/relatorios','/usuarios']:
        response=c.get(path); assert response.status_code==200, response.data[:300]
    with setup.test_request_context('/'):
        d=mod.report(); assert d['incomes']==70000; assert d['opening']==100000; assert d['final']==158000
    read=client(setup,2)
    assert read.get('/comprovante/1').status_code==403
    assert post(read,'cash').status_code==403
    assert read.get('/usuarios').status_code==403
    assert read.get('/exportar.csv').status_code==200
    assert read.get('/relatorio.pdf').data.startswith(b'%PDF')
    assert c.get('/comprovante/1').status_code==200
    assert scalar(setup,'SELECT count(*) FROM receipts')==1
    assert client(setup).get('/').status_code==200

def test_concurrent_settlement(setup):
    c=client(setup); post(c,'opening'); post(c,'account',amount='200',kind='Saída')
    def settle(_): return post(client(setup),'settle',id='1').status_code
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool: assert all(x==200 for x in pool.map(settle,range(5)))
    assert scalar(setup,'SELECT count(*) FROM movements WHERE account_id=1')==1
    assert scalar(setup,'SELECT sum(amount) FROM movements')==80000

def test_validation_permissions_and_rollback(setup):
    c=client(setup); post(c,'opening')
    r=post(c,'cash',amount='200',receipts=(io.BytesIO(b'fake'),'file.png'))
    assert b'inv' in r.data
    assert scalar(setup,'SELECT count(*) FROM movements')==1
    post(c,'cash',amount='NaN'); assert scalar(setup,'SELECT count(*) FROM movements')==1
    post(c,'user',id='1',role='Consulta',active='1')
    assert scalar(setup,'SELECT role FROM users WHERE id=1')=='Administrador'
    treasury=client(setup,3)
    assert post(treasury,'adjust',notes='x').status_code==403
    assert c.post('/operacao/cash',data={}).status_code==400
    with setup.app_context():
        mod.g.role='Consulta'
        with pytest.raises(mod.INTEGRITY_ERRORS): mod.db().execute("INSERT INTO accounts(kind,description,category,amount,due) VALUES('Entrada','x','Doações',100,'2026-12-14')")
        with pytest.raises(mod.INTEGRITY_ERRORS): mod.db().execute('UPDATE movements SET amount=0')

def test_filters_and_login(setup):
    c=client(setup); post(c,'opening'); post(c,'cash',amount='300',description='Oferta'); post(c,'cash',amount='120',kind='Saída',category='Materiais')
    result=c.get('/exportar.csv?kind=Entrada').data.decode('utf-8-sig')
    assert 'Oferta' in result and 'Materiais' not in result and '1300.00' in result
    anon=setup.test_client(); assert anon.get('/').status_code==302
    anon.get('/entrar')
    with anon.session_transaction() as s: csrf=s['csrf']
    assert anon.post('/entrar',data=dict(csrf=csrf,email='admin@example.com',password='a long test password')).status_code==302
    assert anon.get('/').status_code==200

def test_email_activation(setup,monkeypatch):
    sent=[]
    class SMTP:
        def __init__(self,*a,**kw): pass
        def __enter__(self): return self
        def __exit__(self,*a): pass
        def starttls(self): pass
        def send_message(self,msg): sent.append(msg)
    monkeypatch.setenv('SMTP_HOST','smtp.example.com'); monkeypatch.setenv('APP_URL','https://example.com'); monkeypatch.setattr(mod.smtplib,'SMTP',SMTP)
    c=client(setup)
    c.post('/convidar',data=dict(csrf='test',email='new@example.com',role='Consulta'))
    assert sent and scalar(setup,"SELECT verified FROM users WHERE email='new@example.com'")==0
    token=sent[0].get_content().split('/ativar/')[1].split()[0]
    anon=setup.test_client(); assert anon.get('/ativar/'+token).status_code==200
    with anon.session_transaction() as s: csrf=s['csrf']
    assert anon.post('/ativar/'+token,data=dict(csrf=csrf,password='my new secure password')).status_code==302
    assert scalar(setup,"SELECT verified FROM users WHERE email='new@example.com'")==1
    assert anon.get('/ativar/'+token).status_code==400

def test_chunk_upload_and_private_download(setup):
    c=client(setup); post(c,'opening',amount='0')
    content=b'%PDF-1.4\n'+b' '* (5*1024*1024)+b'\n%%EOF'
    token='a'*48
    for part,offset in enumerate(range(0,len(content),2097152)):
        r=c.post('/upload',data={'csrf':'test','token':token,'part':str(part),'file':(io.BytesIO(content[offset:offset+2097152]),'large.pdf')})
        assert r.status_code==200
    post(c,'cash',amount='120',kind='Saída',upload_token=token)
    assert scalar(setup,'SELECT count(*) FROM receipts')==1
    assert scalar(setup,'SELECT count(*) FROM uploads')==0
    assert c.get('/comprovante/1').status_code==302
    parts=[c.get('/comprovante/1?chunk='+str(i)).data for i in range(3)]
    assert b''.join(parts)==content
    assert client(setup,2).get('/comprovante/1?chunk=0').status_code==403
    assert c.get('/arquivo/1').status_code==200

def test_storage_database_policy(setup):
    c=client(setup); post(c,'opening')
    post(c,'cash',amount='1',receipts=(io.BytesIO(b'%PDF-1.4\n%%EOF'),'test.pdf'))
    with setup.app_context():
        if mod.POSTGRES:
            connection=mod.db().conn
            connection.execute("DO $$ BEGIN CREATE ROLE avalanche_policy_test NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$")
            connection.execute('GRANT USAGE ON SCHEMA public TO avalanche_policy_test')
            connection.execute('GRANT SELECT ON receipts TO avalanche_policy_test')
            connection.execute('SET ROLE avalanche_policy_test')
            mod.g.role='Consulta'
            assert mod.db().execute('SELECT count(*) FROM receipts').fetchone()[0]==0
            mod.g.role='Tesouraria'
            assert mod.db().execute('SELECT count(*) FROM receipts').fetchone()[0]==1
        else:
            mod.g.role='Consulta'
            with pytest.raises(sqlite3.DatabaseError): mod.db().execute('SELECT data FROM receipts').fetchall()

def test_initial_password_empty_database(tmp_path,monkeypatch):
    mod.app.config.update(TESTING=True,DATABASE=str(tmp_path/'initial.db'))
    if mod.POSTGRES:
        with mod.app.app_context():
            mod.db().conn.execute('DROP SCHEMA public CASCADE; CREATE SCHEMA public')
    else: mod.init()
    password='initial-password-only-for-tests'
    monkeypatch.setenv('ADMIN_INITIAL_PASSWORD',password)
    c=mod.app.test_client(); c.get('/entrar')
    with c.session_transaction() as s: csrf=s['csrf']
    assert c.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password='wrong')).status_code==200
    assert c.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password=password)).status_code==302
    assert c.get('/').status_code==200
    with mod.app.app_context():
        assert mod.db().execute('SELECT count(*) FROM users').fetchone()[0]==1
        assert mod.db().execute('SELECT count(*) FROM movements').fetchone()[0]==0
    # Changing the environment secret must never reset an existing account.
    monkeypatch.setenv('ADMIN_INITIAL_PASSWORD','another-initial-password')
    anon=mod.app.test_client(); anon.get('/entrar')
    with anon.session_transaction() as s: csrf=s['csrf']
    assert anon.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password='another-initial-password')).status_code==200
    assert anon.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password=password)).status_code==302

def test_individual_initial_credential(tmp_path,monkeypatch):
    import json
    from datetime import datetime,timedelta,timezone
    from pathlib import Path
    mod.app.config.update(TESTING=True,DATABASE=str(tmp_path/'individual.db'))
    mod.init()
    if mod.POSTGRES:
        with mod.app.app_context():
            mod.db().conn.execute('TRUNCATE receipts,uploads,audit,movements,accounts,tokens,attempts,users RESTART IDENTITY CASCADE')
    password='random-test-only-individual-secret'
    config={'email':'fabianoalbers@gmail.com','password_hash':mod.generate_password_hash(password),'expires':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()}
    (tmp_path/'initial_access.json').write_text(json.dumps(config))
    monkeypatch.setattr(mod,'ROOT',tmp_path)
    monkeypatch.delenv('ADMIN_INITIAL_PASSWORD',raising=False)
    c=mod.app.test_client();c.get('/entrar')
    with c.session_transaction() as s: csrf=s['csrf']
    assert c.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password='incorrect')).status_code==200
    assert c.post('/entrar',data=dict(csrf=csrf,email='fabianoalbers@gmail.com',password=password)).status_code==302
    with mod.app.app_context():
        assert mod.db().execute('SELECT count(*) FROM users').fetchone()[0]==1
        assert mod.db().execute('SELECT count(*) FROM movements').fetchone()[0]==0
