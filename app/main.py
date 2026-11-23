from fastapi import FastAPI

app = FastAPI(title="owasp-break-fix-lab")


@app.get("/health")
def health():
    return {"status": "ok"}