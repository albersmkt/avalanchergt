"""Adaptador PostgreSQL para a mesma camada transacional usada localmente."""
import psycopg
from psycopg.rows import dict_row

class Record(dict):
    def __getitem__(self,key):
        return list(self.values())[key] if isinstance(key,int) else super().__getitem__(key)
class Result:
    def __init__(self,cursor,lastrowid=None): self.cursor=cursor; self.lastrowid=lastrowid; self.rowcount=cursor.rowcount
    def fetchone(self):
        r=self.cursor.fetchone(); return Record(r) if r else None
    def fetchall(self): return [Record(r) for r in self.cursor.fetchall()]
    def __iter__(self): return iter(self.fetchall())
class Database:
    def __init__(self,url,role):
        self.conn=psycopg.connect(url,autocommit=True,row_factory=dict_row); self.role=role
    def execute(self,sql,args=()):
        self.conn.execute("SELECT set_config('app.role', %s, false)",(self.role(),))
        if sql=='BEGIN IMMEDIATE':
            self.conn.execute('BEGIN')
            # Serializa escritas financeiras e alterações de acesso entre instâncias.
            return Result(self.conn.execute('SELECT pg_advisory_xact_lock(73421896)'))
        sql=sql.replace('?', '%s')
        if sql.startswith('INSERT OR REPLACE INTO attempts VALUES'):
            sql=sql.replace('INSERT OR REPLACE','INSERT')+' ON CONFLICT (key) DO UPDATE SET count=EXCLUDED.count,last=EXCLUDED.last'
        generated=sql.startswith(('INSERT INTO movements(', 'INSERT INTO accounts('))
        if generated: sql+=' RETURNING id'
        cur=self.conn.execute(sql,args)
        return Result(cur,cur.fetchone()['id'] if generated else None)
    def commit(self): self.conn.execute('COMMIT')
    def rollback(self): self.conn.execute('ROLLBACK')
    def close(self): self.conn.close()
