import os, sqlite3, secrets, hashlib, smtplib, io, csv, json
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from decimal import Decimal, InvalidOperation
from functools import wraps
from email.message import EmailMessage
from pathlib import Path
from flask import Flask, request, session, g, redirect, url_for, render_template, abort, flash, send_file
from werkzeug.datastructures import FileStorage
from werkzeug.security import generate_password_hash, check_password_hash
from PIL import Image

ROOT=Path(__file__).parent
POSTGRES=os.environ.get('DATABASE_URL','')
ON_VERCEL=bool(os.environ.get('VERCEL'))
if ON_VERCEL and (not POSTGRES or not os.environ.get('SECRET_KEY')):
    raise RuntimeError('Configure DATABASE_URL PostgreSQL e SECRET_KEY na Vercel antes do deploy.')
DATA=Path(os.environ.get('DATA_DIR', '/tmp/avalanche' if ON_VERCEL else ROOT/'instance'))
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
key=DATA/'session.key'
if not os.environ.get('SECRET_KEY') and not key.exists():
    try:
        with key.open('x') as f: f.write(secrets.token_hex(32))
        key.chmod(0o600)
    except FileExistsError: pass
app=Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('SECRET_KEY') or key.read_text(), MAX_CONTENT_LENGTH=52*1024*1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=ON_VERCEL or os.environ.get('COOKIE_SECURE')=='1', PERMANENT_SESSION_LIFETIME=timedelta(hours=8), DATABASE=str(DATA/'finance.db'))
if POSTGRES:
    from postgres import Database
    import psycopg
    INTEGRITY_ERRORS=(sqlite3.IntegrityError,psycopg.IntegrityError)
else: INTEGRITY_ERRORS=(sqlite3.IntegrityError,)
CATEGORIES=['Ofertas','Doações','Inscrições','Brechó','Alimentação','Transporte','Materiais','Eventos','Outros']
ROLES=['Administrador','Tesouraria','Consulta']
def today(): return datetime.now(ZoneInfo('America/Sao_Paulo')).date().isoformat()
def now(): return datetime.now(ZoneInfo('America/Sao_Paulo')).isoformat()
def db():
    if 'db' not in g:
        if POSTGRES:
            g.db=Database(POSTGRES,lambda: getattr(g,'role',''))
            return g.db
        g.db=sqlite3.connect(app.config['DATABASE'], timeout=15, isolation_level=None)
        g.db.row_factory=sqlite3.Row
        g.db.execute('PRAGMA foreign_keys=ON')
        g.db.create_function('actor_role',0,lambda: getattr(g,'role',''))
        g.db.set_authorizer(lambda action,table,column,database,trigger: sqlite3.SQLITE_DENY if action==sqlite3.SQLITE_READ and table=='receipts' and column=='data' and getattr(g,'role','') not in ('Administrador','Tesouraria') else sqlite3.SQLITE_OK)
    return g.db
@app.teardown_appcontext
def close(_):
    if 'db' in g: g.db.close()
def init():
    if POSTGRES:
        with app.app_context(): db().conn.execute((ROOT/'schema.postgres.sql').read_text())
        return
    with app.app_context():
        db().executescript('''
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL, password TEXT, role TEXT NOT NULL CHECK(role IN ('Administrador','Tesouraria','Consulta')),active INTEGER NOT NULL DEFAULT 1, verified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY,user_id INTEGER REFERENCES users(id),expires TEXT NOT NULL,used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY,kind TEXT CHECK(kind IN ('Entrada','Saída')),description TEXT NOT NULL,category TEXT NOT NULL,amount INTEGER CHECK(amount>0),due TEXT NOT NULL,party TEXT,notes TEXT,status TEXT NOT NULL DEFAULT 'Em aberto',movement_id INTEGER);
CREATE TABLE IF NOT EXISTS movements(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL,amount INTEGER NOT NULL,date TEXT NOT NULL,party TEXT,method TEXT,notes TEXT,user_id INTEGER NOT NULL REFERENCES users(id),account_id INTEGER REFERENCES accounts(id),reversal_of INTEGER UNIQUE REFERENCES movements(id),request_key TEXT UNIQUE NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_opening ON movements(kind) WHERE kind='Abertura';
CREATE TABLE IF NOT EXISTS receipts(id INTEGER PRIMARY KEY,movement_id INTEGER REFERENCES movements(id),name TEXT,mime TEXT,data BLOB);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id),date TEXT NOT NULL,action TEXT NOT NULL,record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS uploads(token TEXT,part INTEGER,user_id INTEGER REFERENCES users(id),name TEXT,data BLOB,created TEXT,PRIMARY KEY(token,part));
CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,count INTEGER,last TEXT);
CREATE TRIGGER IF NOT EXISTS immutable_m BEFORE UPDATE ON movements BEGIN SELECT RAISE(ABORT,'Histórico imutável'); END;
CREATE TRIGGER IF NOT EXISTS immutable_d BEFORE DELETE ON movements BEGIN SELECT RAISE(ABORT,'Histórico imutável'); END;
CREATE TRIGGER IF NOT EXISTS audit_u BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'Auditoria imutável'); END;
CREATE TRIGGER IF NOT EXISTS audit_d BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'Auditoria imutável'); END;
CREATE TRIGGER IF NOT EXISTS movement_role BEFORE INSERT ON movements WHEN actor_role() NOT IN ('Administrador','Tesouraria') OR (NEW.kind IN ('Abertura','Ajuste','Estorno') AND actor_role()<>'Administrador') BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS account_insert BEFORE INSERT ON accounts WHEN actor_role() NOT IN ('Administrador','Tesouraria') BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS account_update BEFORE UPDATE ON accounts WHEN actor_role() NOT IN ('Administrador','Tesouraria') OR (NEW.status='Cancelada' AND actor_role()<>'Administrador') BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS receipt_insert BEFORE INSERT ON receipts WHEN actor_role() NOT IN ('Administrador','Tesouraria') BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS users_insert BEFORE INSERT ON users WHEN actor_role()<>'Administrador' BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS users_access BEFORE UPDATE OF role,active ON users WHEN actor_role()<>'Administrador' BEGIN SELECT RAISE(ABORT,'Acesso negado'); END;
CREATE TRIGGER IF NOT EXISTS last_admin BEFORE UPDATE OF role,active ON users WHEN OLD.role='Administrador' AND OLD.active=1 AND (NEW.role<>'Administrador' OR NEW.active=0) AND (SELECT count(*) FROM users WHERE role='Administrador' AND active=1)<=1 BEGIN SELECT RAISE(ABORT,'Não é possível remover o último administrador'); END;
CREATE TRIGGER IF NOT EXISTS users_delete BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'Desative o usuário para preservar o histórico'); END;
''')
        Path(app.config['DATABASE']).chmod(0o600)

def audit(action,record): db().execute('INSERT INTO audit(user_id,date,action,record) VALUES(?,?,?,?)',(getattr(g,'uid',None),now(),action,str(record)))
def require(*roles):
    def wrap(fn):
        @wraps(fn)
        def call(*a,**kw):
            if not g.user: return redirect(url_for('login'))
            if roles and g.role not in roles: abort(403)
            return fn(*a,**kw)
        return call
    return wrap
@app.before_request
def before():
    g.user=None; g.role=''; g.uid=None
    if session.get('uid'):
        g.user=db().execute('SELECT * FROM users WHERE id=? AND active=1 AND verified=1',(session['uid'],)).fetchone()
        if g.user: g.role=g.user['role']; g.uid=g.user['id']
    session.setdefault('csrf',secrets.token_hex(32))
    if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(400,'Sessão expirada. Recarregue a página.')
@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['X-Frame-Options']='DENY'; r.headers['Referrer-Policy']='no-referrer'
    r.headers['Content-Security-Policy']="default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    r.headers['Cache-Control']='no-store'
    return r
@app.template_filter('brl')
def brl(n): return 'R$ '+f'{(n or 0)/100:,.2f}'.replace(',','X').replace('.',',').replace('X','.')
@app.template_filter('datebr')
def datebr(s): return '/'.join(s[:10].split('-')[::-1]) if s else '—'
@app.context_processor
def context(): return dict(categories=CATEGORIES,roles=ROLES,today=today(),csrf=session.get('csrf'),request_key=secrets.token_hex(24))
def textfield(name):
    v=request.form.get(name,'').strip()
    if len(v)>2000: raise ValueError('Texto muito longo.')
    return v
def amount(allow_zero=False):
    try:
        raw=request.form.get('amount','').strip().replace(',','.')
        value=Decimal(raw)
        if not value.is_finite() or (value<0 if allow_zero else value<=0) or value>Decimal('999999999') or value.as_tuple().exponent < -2: raise ValueError()
        return int(value*100)
    except (InvalidOperation,ValueError): raise ValueError('Informe um valor positivo com até duas casas decimais.')
def datefield(name):
    s=request.form.get(name,''); datetime.strptime(s,'%Y-%m-%d'); return s
def common():
    description=textfield('description'); category=textfield('category')
    if not description or category not in CATEGORIES: raise ValueError('Descrição e categoria são obrigatórias.')
    return description,category,amount(request.path.endswith('/opening')),textfield('party'),textfield('notes')
def attachments(mid):
    files=[f for f in request.files.getlist('receipts') if f.filename]
    for token in request.form.getlist('upload_token'):
        chunks=db().execute('SELECT * FROM uploads WHERE token=? AND user_id=? ORDER BY part',(token,g.uid)).fetchall()
        if not chunks or [r['part'] for r in chunks]!=list(range(len(chunks))): raise ValueError('Upload incompleto.')
        files.append(FileStorage(stream=io.BytesIO(b''.join(bytes(r['data']) for r in chunks)),filename=chunks[0]['name']))
        db().execute('DELETE FROM uploads WHERE token=? AND user_id=?',(token,g.uid))
    if len(files)>5: raise ValueError('Envie até cinco arquivos por lançamento.')
    for f in files:
        data=f.read(10*1024*1024+1)
        if len(data)>10*1024*1024: raise ValueError('Cada arquivo deve ter até 10 MB.')
        ext=Path(f.filename).suffix.lower()
        if ext=='.pdf' and data.startswith(b'%PDF-') and b'%%EOF' in data[-2048:]: mime='application/pdf'
        elif ext in ('.png','.jpg','.jpeg'):
            try:
                im=Image.open(io.BytesIO(data)); fmt=im.format; im.verify()
                if fmt not in ('PNG','JPEG') or (ext=='.png')!=(fmt=='PNG'): raise ValueError()
                mime='image/png' if fmt=='PNG' else 'image/jpeg'
            except Exception: raise ValueError('Imagem inválida.')
        else: raise ValueError('Comprovante inválido. Use PDF, JPEG ou PNG.')
        db().execute('INSERT INTO receipts(movement_id,name,mime,data) VALUES(?,?,?,?)',(mid,Path(f.filename).name,mime,data))
def movement(kind,description,category,value,date,party='',method='',notes='',account=None,reversal=None,key=None):
    cur=db().execute('INSERT INTO movements(kind,description,category,amount,date,party,method,notes,user_id,account_id,reversal_of,request_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(kind,description,category,value,date,party,method,notes,g.uid,account,reversal,key or secrets.token_hex(24)))
    audit(kind,cur.lastrowid); return cur.lastrowid

def send_token(user):
    host=os.environ.get('SMTP_HOST'); base=os.environ.get('APP_URL','').rstrip('/')
    if not host or not base.startswith('https://'): raise ValueError('Configure SMTP_HOST e APP_URL HTTPS para enviar convites e recuperação.')
    token=secrets.token_urlsafe(40)
    db().execute('INSERT INTO tokens VALUES(?,?,?,0)',(hashlib.sha256(token.encode()).hexdigest(),user['id'],(datetime.now(ZoneInfo('America/Sao_Paulo'))+timedelta(hours=24)).isoformat()))
    msg=EmailMessage(); msg['Subject']='Acesso ao Ministério Avalanche'; msg['From']=os.environ.get('SMTP_FROM',os.environ.get('SMTP_USER','')); msg['To']=user['email']
    msg.set_content(f'Confirme seu e-mail e defina sua senha pelo link abaixo. Válido por 24 horas.\n\n{base}/ativar/{token}\n\nSe você não solicitou, ignore esta mensagem.')
    with smtplib.SMTP(host,int(os.environ.get('SMTP_PORT','587')),timeout=20) as smtp:
        smtp.starttls()
        if os.environ.get('SMTP_USER'): smtp.login(os.environ['SMTP_USER'],os.environ['SMTP_PASSWORD'])
        smtp.send_message(msg)

def limited(key):
    row=db().execute('SELECT * FROM attempts WHERE key=?',(key,)).fetchone()
    recent=(datetime.now(ZoneInfo('America/Sao_Paulo'))-timedelta(minutes=15)).isoformat()
    if row and row['last']>recent and row['count']>=8: abort(429,'Muitas tentativas. Aguarde 15 minutos.')
    count=row['count']+1 if row and row['last']>recent else 1
    db().execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?)',(key,count,now()))
def bootstrap_admin(email, password):
    """Provisiona apenas um banco vazio com credencial individual autorizada."""
    initial=os.environ.get('ADMIN_INITIAL_PASSWORD','')
    if email!='fabianoalbers@gmail.com': return
    valid=len(initial)>=12 and secrets.compare_digest(password.encode(),initial.encode())
    provision=ROOT/'initial_access.json'
    if not valid and provision.exists():
        config=json.loads(provision.read_text())
        if config['email']==email and datetime.fromisoformat(config['expires'])>datetime.now(ZoneInfo('UTC')):
            valid=check_password_hash(config['password_hash'],password)
    if not valid: return
    c=db(); locked=False; previous_role=g.role
    try:
        if POSTGRES:
            c.conn.execute('SELECT pg_advisory_lock(73421897)'); locked=True
            if c.execute("SELECT to_regclass('public.users') AS name").fetchone()['name'] is None:
                init()
        c.execute('BEGIN IMMEDIATE')
        if c.execute('SELECT count(*) FROM users').fetchone()[0]==0:
            g.role='Administrador'
            c.execute('INSERT INTO users(email,password,role,verified) VALUES(?,?,?,1)',(email,generate_password_hash(password),'Administrador'))
            g.uid=c.execute('SELECT id FROM users WHERE email=?',(email,)).fetchone()['id']
            audit('Administrador ativado por credencial inicial autorizada; sem confirmação por e-mail',g.uid)
        c.commit()
    except Exception:
        c.rollback(); raise
    finally:
        g.role=previous_role; g.uid=None
        if locked: c.conn.execute('SELECT pg_advisory_unlock(73421897)')

@app.route('/entrar',methods=['GET','POST'])
def login():
    if request.method=='POST':
        email=textfield('email').lower()
        bootstrap_admin(email,request.form.get('password',''))
        if POSTGRES and db().execute("SELECT to_regclass('public.users') AS name").fetchone()['name'] is None:
            flash('E-mail ou senha inválidos.'); return render_template('auth.html',mode='login')
        limited('login:'+email)
        u=db().execute('SELECT * FROM users WHERE email=? AND active=1 AND verified=1',(email,)).fetchone()
        if u and check_password_hash(u['password'],request.form.get('password','')):
            session.clear(); session['uid']=u['id']; session.permanent=True; return redirect('/')
        flash('E-mail ou senha inválidos.')
    return render_template('auth.html',mode='login')
@app.post('/sair')
def logout(): session.clear(); return redirect('/entrar')
@app.route('/recuperar',methods=['GET','POST'])
def recover():
    if request.method=='POST':
        email=textfield('email').lower(); limited('recovery:'+email); limited('recovery-ip:'+request.remote_addr)
        u=db().execute('SELECT * FROM users WHERE email=? AND active=1',(email,)).fetchone()
        if u:
            try: send_token(u)
            except Exception: app.logger.error('Falha no envio de e-mail de acesso. Verifique a configuração SMTP.')
        flash('Se houver uma conta ativa, você receberá um link de acesso.')
    return render_template('auth.html',mode='recover')
@app.route('/ativar/<token>',methods=['GET','POST'])
def activate(token):
    h=hashlib.sha256(token.encode()).hexdigest()
    row=db().execute('SELECT * FROM tokens WHERE hash=? AND used=0 AND expires>?',(h,now())).fetchone()
    if not row: abort(400,'Convite inválido ou expirado.')
    if request.method=='POST':
        p=request.form.get('password','')
        if len(p)<12: flash('Use uma senha com pelo menos 12 caracteres.')
        else:
            db().execute('BEGIN IMMEDIATE')
            if db().execute('UPDATE tokens SET used=1 WHERE hash=? AND used=0 AND expires>?',(h,now())).rowcount!=1: db().rollback(); abort(400)
            db().execute('UPDATE users SET password=?,verified=1 WHERE id=? AND active=1',(generate_password_hash(p),row['user_id']))
            db().execute('UPDATE tokens SET used=1 WHERE user_id=?',(row['user_id'],))
            g.uid=row['user_id']; audit('Confirmação de e-mail / nova senha',g.uid); db().commit()
            session.clear(); flash('E-mail confirmado. Entre com sua senha.'); return redirect('/entrar')
    return render_template('auth.html',mode='activate')

@app.post('/operacao/<action>')
@require('Administrador','Tesouraria')
def operation(action):
    c=db()
    try:
        c.execute('BEGIN IMMEDIATE')
        if action in ('opening','adjust','reverse','cancel','user') and g.role!='Administrador': abort(403)
        if action in ('opening','adjust','cash'):
            desc,cat,val,party,notes=common(); date=datefield('date')
            if date>today(): raise ValueError('A data efetiva não pode estar no futuro.')
            kind={'opening':'Abertura','adjust':'Ajuste'}.get(action,textfield('kind'))
            if action=='cash' and kind not in ('Entrada','Saída'): raise ValueError('Tipo inválido.')
            if kind=='Saída' or (action=='adjust' and request.form.get('direction')=='negative'): val=-val
            if action=='adjust' and not notes: raise ValueError('A justificativa é obrigatória.')
            if action!='opening' and not c.execute("SELECT 1 FROM movements WHERE kind='Abertura'").fetchone(): raise ValueError('Defina o saldo de abertura primeiro.')
            opening=c.execute("SELECT date FROM movements WHERE kind='Abertura'").fetchone()
            if opening and date<opening['date']: raise ValueError('Data anterior ao saldo de abertura.')
            key=textfield('key')
            if not key: raise ValueError('Identificador ausente.')
            if not c.execute('SELECT 1 FROM movements WHERE request_key=?',(key,)).fetchone():
                mid=movement(kind,desc,cat,val,date,party,textfield('method'),notes,key=key); attachments(mid)
        elif action=='account':
            desc,cat,val,party,notes=common(); kind=textfield('kind')
            if kind not in ('Entrada','Saída'): raise ValueError('Tipo inválido.')
            cur=c.execute('INSERT INTO accounts(kind,description,category,amount,due,party,notes) VALUES(?,?,?,?,?,?,?)',(kind,desc,cat,val,datefield('due'),party,notes)); audit('Conta criada',cur.lastrowid)
        elif action in ('settle','cancel'):
            a=c.execute('SELECT * FROM accounts WHERE id=?',(request.form['id'],)).fetchone()
            if not a: abort(404)
            settle_key='settle:'+str(a['id'])+':'+textfield('key')
            if a['status']=='Em aberto' and not c.execute('SELECT 1 FROM movements WHERE request_key=?',(settle_key,)).fetchone():
                if action=='cancel': c.execute("UPDATE accounts SET status='Cancelada' WHERE id=?",(a['id'],)); audit('Conta cancelada',a['id'])
                else:
                    date=datefield('date'); opening=c.execute("SELECT date FROM movements WHERE kind='Abertura'").fetchone()
                    if not opening or date<opening['date'] or date>today(): raise ValueError('Defina a abertura e escolha uma data efetiva válida.')
                    mid=movement(a['kind'],a['description'],a['category'],a['amount']*(1 if a['kind']=='Entrada' else -1),date,a['party'],textfield('method'),a['notes'],a['id'],key=settle_key)
                    attachments(mid)
                    c.execute('UPDATE accounts SET status=?,movement_id=? WHERE id=?',('Recebida' if a['kind']=='Entrada' else 'Paga',mid,a['id'])); audit('Baixa',a['id'])
        elif action=='reverse':
            m=c.execute('SELECT * FROM movements WHERE id=?',(request.form['id'],)).fetchone(); notes=textfield('notes'); date=datefield('date')
            if not m or m['kind'] in ('Estorno','Abertura'): raise ValueError('Este movimento não pode ser estornado.')
            if not notes or date<m['date'] or date>today(): raise ValueError('Informe justificativa e data válida para o estorno.')
            if not c.execute('SELECT 1 FROM movements WHERE reversal_of=?',(m['id'],)).fetchone():
                movement('Estorno','Estorno: '+m['description'],m['category'],-m['amount'],date,m['party'],m['method'],notes,m['account_id'],m['id'])
                if m['account_id']: c.execute("UPDATE accounts SET status='Em aberto',movement_id=NULL WHERE id=?",(m['account_id'],))
        elif action=='user':
            role=textfield('role')
            if role not in ROLES: raise ValueError('Perfil inválido.')
            c.execute('UPDATE users SET role=?,active=? WHERE id=?',(role,int(request.form.get('active')=='1'),request.form['id'])); audit('Acesso alterado',request.form['id'])
        else: abort(404)
        c.commit(); flash('Operação registrada com sucesso.')
    except (ValueError,*INTEGRITY_ERRORS) as e:
        c.rollback(); flash(str(e))
    except Exception:
        c.rollback(); raise
    return redirect(request.referrer if request.referrer and request.referrer.startswith(request.host_url) else '/')

@app.post('/convidar')
@require('Administrador')
def invite():
    try:
        email=textfield('email').lower(); role=textfield('role')
        if '@' not in email or role not in ROLES: raise ValueError('E-mail ou perfil inválido.')
        db().execute('BEGIN IMMEDIATE')
        u=db().execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        if not u:
            db().execute('INSERT INTO users(email,role) VALUES(?,?)',(email,role)); u=db().execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        send_token(u); audit('Convite enviado',u['id']); db().commit(); flash('Convite enviado.')
    except Exception:
        db().rollback(); flash('Não foi possível enviar. Verifique o e-mail e a configuração SMTP.')
    return redirect('/usuarios')

def period():
    start=request.args.get('start',today()[:7]+'-01'); end=request.args.get('end',today())
    preset=request.args.get('period')
    if preset=='previous':
        first=datetime.strptime(today()[:7]+'-01','%Y-%m-%d'); last=first-timedelta(days=1); start=last.strftime('%Y-%m-01'); end=last.strftime('%Y-%m-%d')
    elif preset=='current': start=today()[:7]+'-01'; end=today()
    try:
        datetime.strptime(start,'%Y-%m-%d'); datetime.strptime(end,'%Y-%m-%d')
        if start>end: raise ValueError()
    except ValueError: abort(400,'Período inválido.')
    return start,end

def report():
    start,end=period(); c=db(); category=request.args.get('category',''); kind=request.args.get('kind','')
    rows=c.execute('SELECT m.*,u.email responsible FROM movements m JOIN users u ON u.id=m.user_id WHERE date BETWEEN ? AND ? ORDER BY date,m.id',(start,end)).fetchall()
    previous=c.execute('SELECT coalesce(sum(amount),0) FROM movements WHERE date<?',(start,)).fetchone()[0]; running=previous; result=[]
    for r in rows:
        running+=r['amount']; d=dict(r); d['balance']=running
        d['receipts']=c.execute('SELECT id,name FROM receipts WHERE movement_id=?',(r['id'],)).fetchall()
        d['reversed']=c.execute('SELECT id FROM movements WHERE reversal_of=?',(r['id'],)).fetchone()
        if (not category or r['category']==category) and (not kind or r['kind']==kind): result.append(d)
    incomes=sum(r['amount'] for r in rows if r['kind']=='Entrada'); expenses=-sum(r['amount'] for r in rows if r['kind']=='Saída')
    adjustments=sum(r['amount'] for r in rows if r['kind'] in ('Ajuste','Estorno')); opening=sum(r['amount'] for r in rows if r['kind']=='Abertura')
    totals={cat:sum(r['amount'] for r in rows if r['category']==cat and r['kind']!='Abertura') for cat in CATEGORIES}
    return dict(start=start,end=end,rows=result,previous=previous,final=running,incomes=incomes,expenses=expenses,adjustments=adjustments,opening=opening,totals=totals,category=category,kind=kind)
@app.route('/')
@app.route('/<page>')
@require()
def main(page='painel'):
    if page not in ('painel','caixa','pagar','receber','extrato','relatorios','usuarios'): abort(404)
    if page=='usuarios' and g.role!='Administrador': abort(403)
    c=db(); data=report()
    accounts=[dict(r) for r in c.execute('SELECT * FROM accounts ORDER BY due,id')]
    for a in accounts: a['display_status']='Vencida' if a['status']=='Em aberto' and a['due']<today() else a['status']
    return render_template('main.html',page=page,balance=c.execute('SELECT coalesce(sum(amount),0) FROM movements').fetchone()[0],opened=c.execute("SELECT 1 FROM movements WHERE kind='Abertura'").fetchone(),accounts=accounts,users=c.execute('SELECT id,email,role,active,verified FROM users').fetchall() if page=='usuarios' else [],audit=c.execute('SELECT a.*,u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 200').fetchall() if page=='usuarios' else [],**data)
@app.post('/upload')
@require('Administrador','Tesouraria')
def upload_chunk():
    token=textfield('token'); part=int(request.form.get('part','-1')); file=request.files.get('file')
    if len(token)!=48 or any(c not in '0123456789abcdef' for c in token) or part not in range(5) or not file: abort(400)
    data=file.read(2*1024*1024+1)
    if len(data)>2*1024*1024: abort(413)
    db().execute('BEGIN IMMEDIATE')
    try:
        db().execute('DELETE FROM uploads WHERE created<?',((datetime.now(ZoneInfo('America/Sao_Paulo'))-timedelta(hours=1)).isoformat(),))
        total=db().execute('SELECT coalesce(sum(length(data)),0) FROM uploads WHERE user_id=?',(g.uid,)).fetchone()[0]
        if total+len(data)>60*1024*1024: raise ValueError('Limite temporário de uploads atingido.')
        db().execute('INSERT INTO uploads VALUES(?,?,?,?,?,?)',(token,part,g.uid,Path(file.filename).name,data,now())); db().commit()
    except Exception:
        db().rollback(); raise
    return {'ok':True}
@app.get('/arquivo/<int:id>')
@require('Administrador','Tesouraria')
def download_page(id):
    if not db().execute('SELECT id FROM receipts WHERE id=?',(id,)).fetchone(): abort(404)
    row=db().execute('SELECT name FROM receipts WHERE id=?',(id,)).fetchone()
    return render_template('download.html',id=id,filename=row['name'])
@app.get('/comprovante/<int:id>')
@require('Administrador','Tesouraria')
def receipt(id):
    row=db().execute('SELECT * FROM receipts WHERE id=?',(id,)).fetchone()
    if not row: abort(404)
    data=bytes(row['data'])
    if 'chunk' in request.args:
        try: part=int(request.args['chunk'])
        except ValueError: abort(400)
        if part<0 or part*2097152>=len(data): abort(404)
        response=send_file(io.BytesIO(data[part*2097152:(part+1)*2097152]),mimetype='application/octet-stream')
        response.headers['X-Parts']=str((len(data)+2097151)//2097152)
        return response
    if len(data)>4*1024*1024: return redirect(url_for('download_page',id=id))
    return send_file(io.BytesIO(data),mimetype=row['mime'],as_attachment=True,download_name=row['name'])
@app.get('/exportar.csv')
@require()
def export_csv():
    d=report(); s=io.StringIO(); w=csv.writer(s,delimiter=';'); w.writerow(['Data','Descrição','Categoria','Responsável','Tipo','Entrada','Saída','Saldo acumulado'])
    w.writerow(['','Saldo anterior','','','','','',f"{d['previous']/100:.2f}"])
    for r in d['rows']:
        safe=lambda v: "'"+v if v and v[0] in '=+-@\t\r' else v
        w.writerow([datebr(r['date']),safe(r['description']),r['category'],safe(r['responsible']),r['kind'],f"{max(r['amount'],0)/100:.2f}",f"{max(-r['amount'],0)/100:.2f}",f"{r['balance']/100:.2f}"])
    return send_file(io.BytesIO(('\ufeff'+s.getvalue()).encode()),mimetype='text/csv',as_attachment=True,download_name='extrato.csv')
@app.get('/relatorio.pdf')
@require()
def export_pdf():
    from reportlab.pdfgen.canvas import Canvas
    d=report(); out=io.BytesIO(); pdf=Canvas(out); y=800
    def line(s):
        nonlocal y
        if y<50: pdf.showPage(); y=800
        pdf.drawString(40,y,s[:110]); y-=21
    line('Ministério Avalanche — Relatório financeiro'); line(f"{datebr(d['start'])} a {datebr(d['end'])}")
    for k,label in [('previous','Saldo anterior'),('opening','Saldo de abertura'),('incomes','Entradas realizadas'),('expenses','Saídas realizadas'),('adjustments','Ajustes e estornos'),('final','Saldo final')]: line(label+': '+brl(d[k]))
    line('Totais líquidos por categoria (sem abertura)')
    for cat,val in d['totals'].items(): line(cat+': '+brl(val))
    line('Contas pendentes por vencimento')
    for a in db().execute("SELECT * FROM accounts WHERE status='Em aberto' AND due BETWEEN ? AND ? ORDER BY due",(d['start'],d['end'])): line(f"{datebr(a['due'])} | {a['kind']} | {a['description']} | {brl(a['amount'])}")
    pdf.save(); out.seek(0); return send_file(out,mimetype='application/pdf',as_attachment=True,download_name='relatorio.pdf')
@app.cli.command('invite-admin')
def invite_admin():
    g.role='Administrador'; email='fabianoalbers@gmail.com'
    db().execute('BEGIN IMMEDIATE')
    try:
        u=db().execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        if not u:
            db().execute('INSERT INTO users(email,role) VALUES(?,?)',(email,'Administrador')); u=db().execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        send_token(u); audit('Convite inicial',u['id']); db().commit(); print('Convite enviado ao administrador inicial.')
    except Exception:
        db().rollback(); raise
@app.cli.command('init-db')
def init_command():
    init(); print('Banco inicializado.')
if not POSTGRES: init()
