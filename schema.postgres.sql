CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL, password TEXT, role TEXT NOT NULL CHECK(role IN ('Administrador','Tesouraria','Consulta')),active INTEGER NOT NULL DEFAULT 1, verified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY,user_id INTEGER REFERENCES users(id),expires TEXT NOT NULL,used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS accounts(id SERIAL PRIMARY KEY,kind TEXT CHECK(kind IN ('Entrada','Saída')),description TEXT NOT NULL,category TEXT NOT NULL,amount BIGINT CHECK(amount>0),due TEXT NOT NULL,party TEXT,notes TEXT,status TEXT NOT NULL DEFAULT 'Em aberto',movement_id INTEGER);
CREATE TABLE IF NOT EXISTS movements(id SERIAL PRIMARY KEY,kind TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL,amount BIGINT NOT NULL,date TEXT NOT NULL,party TEXT,method TEXT,notes TEXT,user_id INTEGER NOT NULL REFERENCES users(id),account_id INTEGER REFERENCES accounts(id),reversal_of INTEGER UNIQUE REFERENCES movements(id),request_key TEXT UNIQUE NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS one_opening ON movements(kind) WHERE kind='Abertura';
CREATE TABLE IF NOT EXISTS receipts(id SERIAL PRIMARY KEY,movement_id INTEGER REFERENCES movements(id),name TEXT,mime TEXT,data BYTEA);
CREATE TABLE IF NOT EXISTS audit(id SERIAL PRIMARY KEY,user_id INTEGER REFERENCES users(id),date TEXT NOT NULL,action TEXT NOT NULL,record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,count INTEGER,last TEXT);
CREATE OR REPLACE FUNCTION avalanche_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE role_name text := coalesce(current_setting('app.role',true),'');
BEGIN
 IF TG_TABLE_NAME IN ('movements','audit') AND TG_OP IN ('UPDATE','DELETE') THEN RAISE EXCEPTION 'Histórico imutável' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='users' AND TG_OP='DELETE' THEN RAISE EXCEPTION 'Desative o usuário' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='users' AND TG_OP='UPDATE' THEN
  IF (NEW.role<>OLD.role OR NEW.active<>OLD.active) AND role_name<>'Administrador' THEN RAISE EXCEPTION 'Acesso negado' USING ERRCODE='23514'; END IF;
  IF OLD.role='Administrador' AND OLD.active=1 AND (NEW.role<>'Administrador' OR NEW.active=0) AND (SELECT count(*) FROM users WHERE role='Administrador' AND active=1)<=1 THEN RAISE EXCEPTION 'Não é possível remover o último administrador' USING ERRCODE='23514'; END IF;
 ELSIF TG_TABLE_NAME='users' AND TG_OP='INSERT' AND role_name<>'Administrador' THEN RAISE EXCEPTION 'Acesso negado' USING ERRCODE='23514';
 END IF;
 IF TG_TABLE_NAME IN ('movements','accounts','receipts') AND role_name NOT IN ('Administrador','Tesouraria') THEN RAISE EXCEPTION 'Acesso negado' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='movements' THEN IF NEW.kind IN ('Abertura','Ajuste','Estorno') AND role_name<>'Administrador' THEN RAISE EXCEPTION 'Acesso negado' USING ERRCODE='23514'; END IF;
 END IF;
 IF TG_TABLE_NAME='accounts' THEN IF NEW.status='Cancelada' AND role_name<>'Administrador' THEN RAISE EXCEPTION 'Acesso negado' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['movements','audit','users','accounts','receipts'] LOOP
  EXECUTE format('DROP TRIGGER IF EXISTS access_guard ON %I',t);
  EXECUTE format('CREATE TRIGGER access_guard BEFORE INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION avalanche_guard()',t);
 END LOOP;
END $$;
ALTER TABLE receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS private_receipts ON receipts;
CREATE POLICY private_receipts ON receipts USING (current_setting('app.role',true) IN ('Administrador','Tesouraria')) WITH CHECK (current_setting('app.role',true) IN ('Administrador','Tesouraria'));

CREATE TABLE IF NOT EXISTS uploads(token TEXT,part INTEGER,user_id INTEGER REFERENCES users(id),name TEXT,data BYTEA,created TEXT,PRIMARY KEY(token,part));
ALTER TABLE uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE uploads FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS private_uploads ON uploads;
CREATE POLICY private_uploads ON uploads USING (current_setting('app.role',true) IN ('Administrador','Tesouraria')) WITH CHECK (current_setting('app.role',true) IN ('Administrador','Tesouraria'));
