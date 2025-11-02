# honeypot/main.py
from fastapi import FastAPI, Request, Response
import pymysql as mysql
import os, json, time
from dotenv import load_dotenv

load_dotenv()  # loads .env file if present

DB_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("MYSQL_PORT", "3306"))
DB_USER = os.getenv("MYSQL_USER", "hp_user")
DB_PASS = os.getenv("MYSQL_PASSWORD", "hp_user_pw")
DB_NAME = os.getenv("MYSQL_DB", "sqli_honeypot")

# Use PyMySQL's error class
Error = mysql.MySQLError

app = FastAPI(title="SQLi Honeypot")

def get_conn():
    # Return a pymysql connection
    return mysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASS,
        database=DB_NAME,
        charset="utf8mb4",
        cursorclass=mysql.cursors.DictCursor,
        autocommit=False
    )

def init_db():
    conn = None
    try:
        conn = get_conn()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS attacks (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            ts DOUBLE NOT NULL,
            client_ip VARCHAR(128),
            path VARCHAR(512),
            raw_request LONGTEXT,
            parsed_sql LONGTEXT,
            response LONGTEXT
        )
        """)
        conn.commit()
    except Error as e:
        print("DB init error:", e)
    finally:
        if conn:
            conn.close()

@app.on_event("startup")
def startup():
    init_db()
    print("✅ Honeypot connected to MySQL successfully (if no errors above).")

@app.api_route("/{path:path}", methods=["GET","POST","PUT","DELETE","PATCH","OPTIONS"])
async def honey(path: str, request: Request):
    body = await request.body()
    client_ip = request.client.host if request.client else "unknown"
    parsed_sql = request.headers.get("x-parsed-sql", "")
    fake_rows = [{"id":1,"name":"Alice"}, {"id":2,"name":"Bob"}]
    response_data = {"status": "ok", "rows": fake_rows}

    conn = None
    try:
        conn = get_conn()
        cursor = conn.cursor()
        insert_sql = """
          INSERT INTO attacks (ts, client_ip, path, raw_request, parsed_sql, response)
          VALUES (%s, %s, %s, %s, %s, %s)
        """
        cursor.execute(insert_sql, (
            time.time(),
            client_ip,
            request.url.path,
            body.decode(errors="ignore"),
            parsed_sql,
            json.dumps(response_data)
        ))
        conn.commit()
    except Error as e:
        # print the DB error but don't crash the service
        print("DB insert error:", e)
        if conn:
            try:
                conn.rollback()
            except Exception:
                pass
    finally:
        if conn:
            conn.close()

    return Response(content=json.dumps(response_data), media_type="application/json")
