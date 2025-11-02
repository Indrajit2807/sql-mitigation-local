# proxy/main.py
from fastapi import FastAPI, Request, Response
import uuid, httpx, os
from detection import is_suspicious, extract_sql_like

HONEYPOT = os.getenv("HONEYPOT_URL", "http://localhost:9000")
app = FastAPI(title="SQLi Mitigation Proxy")

async def forward(url, request: Request, body: bytes, parsed_sql: str = ""):
    headers = dict(request.headers)
    if parsed_sql:
        headers["X-PARSED-SQL"] = parsed_sql[:4096]  # send to honeypot
    async with httpx.AsyncClient() as client:
        r = await client.request(
            request.method,
            f"{url}{request.url.path}",
            headers=headers,
            content=body,
            params=dict(request.query_params)
        )
    return r

@app.api_route("/{path:path}", methods=["GET","POST","PUT","DELETE","PATCH","OPTIONS"])
async def proxy(path: str, request: Request):
    body = await request.body()
    payload = body.decode(errors="ignore") if body else ""
    sql_frag = extract_sql_like(payload)
    heuristic = is_suspicious(sql_frag)

    if heuristic:
        r = await forward(HONEYPOT, request, body, parsed_sql=sql_frag)
        return Response(status_code=r.status_code, content=r.content, headers=dict(r.headers))
    else:
        return Response(status_code=200, content=b"OK - forwarded to origin (placeholder)", media_type="text/plain")
